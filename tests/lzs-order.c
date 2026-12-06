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

#include <stdio.h>
#include <string.h>

#include "../src/lzs.h"

/* REQ-PROTO-EXT-001: no packet may depend on another packet's history. */
int main(void)
{
	static const int lengths[] = { 0, 1, 2, 100, 200, 576, 1400, 1400 };
	static const unsigned int orders[][8] = {
		{ 7, 6, 5, 4, 3, 2, 1, 0 },
		{ 3, 0, 6, 2, 7, 1, 5, 4 },
		/* Lost packets and duplicates change the preceding history. */
		{ 3, 4, 3, 7, 5, 7, 4, 5 },
	};
	unsigned char packets[8][1400], expected[8][1600];
	unsigned char compressed[1600], plain[1400];
	int expected_len[8];
	unsigned int i, pass, pos;
	int n, len;

	for (i = 0; i < 8; i++)
		for (n = 0; n < lengths[i]; n++)
			packets[i][n] = 'A' + ((n + (int)i) % 61);
	/* Reuse the same pair at different offsets in different packets. */
	memset(packets[3], 'q', lengths[3]);
	packets[4][150] = packets[4][151] = 'q';
	memcpy(packets[7], packets[6], lengths[6]);
	packets[7][700] ^= 1;

	for (i = 0; i < 8; i++) {
		expected_len[i] = lzs_compress(expected[i], sizeof(expected[i]),
					       packets[i], lengths[i]);
		if (expected_len[i] <= 0) {
			fprintf(stderr,
				"FAIL: packet %u: compression returned %d\n", i,
				expected_len[i]);
			return 1;
		}
	}

	for (pass = 0; pass < sizeof(orders) / sizeof(orders[0]); pass++) {
		for (pos = 0; pos < 8; pos++) {
			i = orders[pass][pos];
			len = lzs_compress(compressed, sizeof(compressed),
					   packets[i], lengths[i]);
			if (len != expected_len[i] ||
			    memcmp(compressed, expected[i], len) != 0) {
				fprintf(stderr,
					"FAIL: order %u position %u packet %u: output changed (length %d, expected %d)\n",
					pass, pos, i, len, expected_len[i]);
				return 1;
			}
			len = lzs_decompress(plain, sizeof(plain), compressed,
					     len);
			if (len != lengths[i] ||
			    memcmp(plain, packets[i], lengths[i]) != 0) {
				fprintf(stderr,
					"FAIL: order %u position %u packet %u: independent decompression returned %d, expected %d bytes\n",
					pass, pos, i, len, lengths[i]);
				return 1;
			}
		}
	}
	printf("PASS: REQ-PROTO-EXT-001: 24 reordered, duplicated or omitted packet checks\n");
	return 0;
}
