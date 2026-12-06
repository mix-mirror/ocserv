/*
 * Copyright (C) 2026 Pavel Lavrukhin
 *
 * This file is part of ocserv.
 *
 * ocserv is free software: you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 2 of the License, or
 * (at your option) any later version.
 *
 * ocserv is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * Compares lzs_compress() with the implementation it replaced
 * (tests/lzs-ref.c, built as lzs_compress_ref()): for every input and
 * every output size both must return the same value and write the same
 * bytes, and the output must decompress to the input.
 *
 * With --bench it times both instead.
 */

#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "../src/lzs.h"

int lzs_compress_ref(unsigned char *dst, int dstlen, const unsigned char *src,
		     int srclen);

enum {
	KIND_RANDOM,
	KIND_TEXT,
	KIND_SAME,
	KIND_PERIOD2,
	KIND_PERIOD3,
	KIND_ALPHABET4,
	KIND_ALPHABET16,
	KIND_ALPHABET64,
	KIND_TAIL_MATCH,
	KIND_FAR_MATCH,
	KIND_MAX
};

static const char *const kind_name[KIND_MAX] = {
	"random",    "text",	   "same",	 "period2",    "period3",
	"alphabet4", "alphabet16", "alphabet64", "tail-match", "far-match",
};

static uint64_t rng_state;

static uint32_t rng(void)
{
	/* xorshift64* */
	rng_state ^= rng_state >> 12;
	rng_state ^= rng_state << 25;
	rng_state ^= rng_state >> 27;
	return (uint32_t)((rng_state * 0x2545F4914F6CDD1DULL) >> 32);
}

static void fill(unsigned char *buf, int len, int kind, unsigned int seed)
{
	static const char *const words[] = { "GET ",  "HTTP/1.1\r\n", "Host: ",
					     "the ",  "example.com",  "\r\n",
					     "data=", "0123456789",   "of " };
	int i, n;

	rng_state = 0x9E3779B97F4A7C15ULL ^ ((uint64_t)seed << 32) ^
		    (uint64_t)(kind + 1);
	for (i = 0; i < 8; i++)
		rng();

	switch (kind) {
	case KIND_RANDOM:
		for (i = 0; i < len; i++)
			buf[i] = rng();
		break;
	case KIND_TEXT:
		for (i = 0; i < len;) {
			const char *w = words[rng() % (sizeof(words) /
						       sizeof(words[0]))];

			for (; *w && i < len; w++)
				buf[i++] = *w;
		}
		break;
	case KIND_SAME:
		memset(buf, 'a' + seed % 3, len);
		break;
	case KIND_PERIOD2:
	case KIND_PERIOD3:
		n = kind == KIND_PERIOD2 ? 2 : 3;
		for (i = 0; i < len; i++)
			buf[i] = 'A' + (i % n) + seed % 5;
		break;
	case KIND_ALPHABET4:
		for (i = 0; i < len; i++)
			buf[i] = "abcd"[rng() & 3];
		break;
	case KIND_ALPHABET16:
	case KIND_ALPHABET64:
		/* 256 and 4096 different pairs of bytes: each pair repeats
		 * inside the window, between pairs that differ from it */
		n = kind == KIND_ALPHABET16 ? 16 : 64;
		for (i = 0; i < len; i++)
			buf[i] = '0' + rng() % n;
		break;
	case KIND_TAIL_MATCH:
		/* random data whose end repeats an earlier part of it */
		for (i = 0; i < len; i++)
			buf[i] = rng();
		n = len / 4;
		if (n > 0)
			memcpy(buf + len - n, buf + len / 3, n);
		break;
	case KIND_FAR_MATCH:
		/* matches at distances around the 2048-byte window */
		for (i = 0; i < len; i++)
			buf[i] = rng();
		for (i = 2064; i + 8 <= len; i += 61)
			memcpy(buf + i, buf + i - 2040 - (i % 16), 8);
		break;
	}
}

/* An allocation of exactly n bytes, so that a sanitizer sees an overrun */
static unsigned char *exact(int n)
{
	unsigned char *p = malloc(n > 0 ? n : 1);

	if (p == NULL) {
		fprintf(stderr, "out of memory\n");
		exit(2);
	}
	return n > 0 ? p : p + 1;
}

static void release(unsigned char *p, int n)
{
	free(n > 0 ? p : p - 1);
}

static unsigned long checks;

/* compare() found a difference */
#define DIFFERS INT_MIN

static int compare(const unsigned char *src, int srclen, int dstlen,
		   const char *what, unsigned int seed)
{
	unsigned char *a = exact(dstlen), *b = exact(dstlen);
	int ra, rb, ret = 0;

	if (dstlen > 0) {
		memset(a, 0x5a, dstlen);
		memset(b, 0x5a, dstlen);
	}
	ra = lzs_compress_ref(a, dstlen, src, srclen);
	rb = lzs_compress(b, dstlen, src, srclen);
	checks++;

	if (ra != rb) {
		fprintf(stderr,
			"%s seed %u srclen %d dstlen %d: returned %d, reference %d\n",
			what, seed, srclen, dstlen, rb, ra);
		ret = 1;
	} else if (dstlen > 0 && memcmp(a, b, dstlen) != 0) {
		int i;

		for (i = 0; a[i] == b[i]; i++)
			;
		fprintf(stderr,
			"%s seed %u srclen %d dstlen %d: output differs at byte %d (0x%02x, reference 0x%02x)\n",
			what, seed, srclen, dstlen, i, b[i], a[i]);
		ret = 1;
	} else if (ra > 0) {
		unsigned char *plain = exact(srclen);
		int rp = lzs_decompress(plain, srclen, b, rb);

		if (rp != srclen ||
		    (srclen > 0 && memcmp(plain, src, srclen) != 0)) {
			fprintf(stderr,
				"%s seed %u srclen %d: output does not decompress to the input (%d)\n",
				what, seed, srclen, rp);
			ret = 1;
		}
		release(plain, srclen);
	}

	release(a, dstlen);
	release(b, dstlen);
	return ret ? DIFFERS : ra;
}

static int check_input(int srclen, int kind, unsigned int seed)
{
	unsigned char *src = exact(srclen);
	/* 9 bits for a byte and 16 for the end marker is the longest output */
	int room = srclen + srclen / 8 + 4;
	int full, i, failed = 0;
	const int cut[] = { 0, 1, 2, 3 };

	fill(src, srclen, kind, seed);

	full = compare(src, srclen, room, kind_name[kind], seed);
	if (full == DIFFERS) {
		failed = 1;
	} else if (full >= 0) {
		/* the output buffer ends exactly at the output, and before it */
		for (i = 0; i < (int)(sizeof(cut) / sizeof(cut[0])); i++) {
			if (full - cut[i] < 0)
				break;
			if (compare(src, srclen, full - cut[i], kind_name[kind],
				    seed) == DIFFERS)
				failed = 1;
		}
		if (compare(src, srclen, full / 2, kind_name[kind], seed) ==
		    DIFFERS)
			failed = 1;
		if (compare(src, srclen, 0, kind_name[kind], seed) == DIFFERS)
			failed = 1;
	}

	release(src, srclen);
	return failed;
}

/*
 * A compressor that keeps its history table between calls must not take
 * what an earlier call left there for a position of the current input,
 * however many calls lie between the two. 'first' fills the table with
 * positions of one pair of bytes; 'last' has that pair once, behind the
 * place a leftover entry would point to. The counts tried are around the
 * point where a 16-bit count of calls comes round.
 */
static int check_reuse(void)
{
	static const int between[] = { 0, 1, 65533, 65534, 65535, 65536 };
	unsigned char first[100], last[200], small[3] = { 1, 2, 3 }, out[400];
	unsigned int i;
	int n, failed = 0;

	memset(first, 'q', sizeof(first));
	for (n = 0; n < (int)sizeof(last); n++)
		last[n] = 'A' + n % 61;
	last[150] = last[151] = 'q';

	for (i = 0; i < sizeof(between) / sizeof(between[0]) && !failed; i++) {
		lzs_compress(out, sizeof(out), first, sizeof(first));
		for (n = 0; n < between[i]; n++)
			lzs_compress(out, sizeof(out), small, sizeof(small));
		if (compare(last, sizeof(last), sizeof(out), "reuse",
			    between[i]) == DIFFERS)
			failed = 1;
	}
	return failed;
}

static int test(void)
{
	static const int more[] = { 4095,  4096,  4097,	 8191,	8192,
				    16384, 65534, 65535, 65536, 65537 };
	int len, kind, failed = 0;
	unsigned int seed, i;

	/* every length across the 2048-byte window and the wrap of the ring */
	for (len = 0; len <= 2100 && !failed; len++)
		for (kind = 0; kind < KIND_MAX; kind++)
			for (seed = 0; seed < 2; seed++)
				failed |= check_input(len, kind, seed);

	/* matches at distances up to and beyond the window */
	for (len = 2101; len <= 3000 && !failed; len++)
		failed |= check_input(len, KIND_FAR_MATCH, len & 1);

	for (i = 0; i < sizeof(more) / sizeof(more[0]) && !failed; i++)
		for (kind = 0; kind < KIND_MAX; kind++)
			for (seed = 0; seed < 2; seed++)
				failed |= check_input(more[i], kind, seed);

	if (!failed)
		failed = check_reuse();

	if (failed) {
		fprintf(stderr,
			"FAIL: lzs_compress() differs from the reference\n");
		return 1;
	}
	printf("PASS: %lu comparisons, the output is the same as the reference\n",
	       checks);
	return 0;
}

static double now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1e9 + ts.tv_nsec;
}

static int cmp_double(const void *a, const void *b)
{
	double x = *(const double *)a, y = *(const double *)b;

	return (x > y) - (x < y);
}

typedef int (*compress_fn)(unsigned char *, int, const unsigned char *, int);

#define TRIALS 9

static void bench(const char *label)
{
	static const int sizes[] = { 40, 200, 576, 1400 };
	static const int kinds[] = { KIND_RANDOM, KIND_TEXT, KIND_ALPHABET4 };
	const compress_fn fn[2] = { lzs_compress_ref, lzs_compress };
	unsigned char src[1400], dst[2048];
	volatile int sink = 0;
	unsigned int s, k, f, t;
	int i;

	for (k = 0; k < sizeof(kinds) / sizeof(kinds[0]); k++) {
		for (s = 0; s < sizeof(sizes) / sizeof(sizes[0]); s++) {
			double ns[2][TRIALS];
			const int iters = 4000;

			fill(src, sizes[s], kinds[k], 7);
			for (f = 0; f < 2; f++) /* warm up */
				for (i = 0; i < iters / 4; i++)
					sink += fn[f](dst, sizeof(dst), src,
						      sizes[s]);

			/* the two alternate, so that load on the host hits both */
			for (t = 0; t < TRIALS; t++) {
				for (f = 0; f < 2; f++) {
					double start = now_ns();

					for (i = 0; i < iters; i++)
						sink += fn[f](dst, sizeof(dst),
							      src, sizes[s]);
					ns[f][t] = (now_ns() - start) / iters;
				}
			}
			for (f = 0; f < 2; f++)
				qsort(ns[f], TRIALS, sizeof(double),
				      cmp_double);

			printf("{\"variant\": \"%s\", \"data\": \"%s\", \"size\": %d, "
			       "\"out\": %d, "
			       "\"ref_ns_median\": %.1f, \"ref_ns_min\": %.1f, "
			       "\"new_ns_median\": %.1f, \"new_ns_min\": %.1f, "
			       "\"speedup_median\": %.2f}\n",
			       label, kind_name[kinds[k]], sizes[s],
			       lzs_compress(dst, sizeof(dst), src, sizes[s]),
			       ns[0][TRIALS / 2], ns[0][0], ns[1][TRIALS / 2],
			       ns[1][0], ns[0][TRIALS / 2] / ns[1][TRIALS / 2]);
		}
	}
	(void)sink;
}

int main(int argc, char **argv)
{
	if (argc >= 2 && strcmp(argv[1], "--bench") == 0) {
		bench(argc >= 3 ? argv[2] : "default");
		return 0;
	}
	return test();
}
