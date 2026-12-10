/*
 * Copyright (C) 2025 Nikos Mavrogiannopoulos
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * Test: vhost config inheritance (#705).
 *
 * Verifies that a named vhost inherits a representative spread of fields
 * from the default vhost when those fields are not set in the vhost section,
 * and that vhost-specific values correctly override inherited ones.
 *
 * Covers both the ReloadableConfig path (cfg_copy_without_lists) and the
 * static_cfg_st path (vhost_inherit_static_config).
 */

#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <inttypes.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <errno.h>
#include <talloc.h>

#include "../src/main.h"
#include "../src/tlslib.h"
#include <snapshot.h>

/* -----------------------------------------------------------------------
 * TLS stubs: config.c calls these five functions; no real TLS is needed.
 * ----------------------------------------------------------------------- */
void tls_vhost_init(struct vhost_cfg_st *v)
{
	(void)v;
}
void tls_vhost_deinit(struct vhost_cfg_st *v)
{
	(void)v;
}
void tls_load_files(struct main_server_st *s, struct vhost_cfg_st *v,
		    unsigned int silent)
{
	(void)s;
	(void)v;
	(void)silent;
}
void tls_load_prio(struct main_server_st *s, struct vhost_cfg_st *v)
{
	(void)s;
	(void)v;
}
void tls_reload_crl(struct main_server_st *s, struct vhost_cfg_st *v,
		    unsigned int force)
{
	(void)s;
	(void)v;
	(void)force;
}
void *calc_sha1_hash(void *pool, char *file, unsigned int cert)
{
	(void)pool;
	(void)file;
	(void)cert;
	return NULL;
}

/* -----------------------------------------------------------------------
 * Compression stub: called from config.c under OCSERV_WORKER_PROCESS.
 * ----------------------------------------------------------------------- */
unsigned int switch_comp_priority(void *pool, const char *modstring)
{
	(void)pool;
	(void)modstring;
	return 1;
}

/* -----------------------------------------------------------------------
 * Worker group-list globals: used by the OCSERV_WORKER_PROCESS auth stubs
 * at the bottom of config.c.
 * ----------------------------------------------------------------------- */
char **pam_auth_group_list = NULL;
unsigned int pam_auth_group_list_size = 0;
char **gssapi_auth_group_list = NULL;
unsigned int gssapi_auth_group_list_size = 0;
char **plain_auth_group_list = NULL;
unsigned int plain_auth_group_list_size = 0;

/* -----------------------------------------------------------------------
 * Snapshot stubs: config.c creates/looks up file snapshots on Linux
 * (PROC_FS_SUPPORTED).  For the unit test we don't need real snapshots:
 * the snapshot of a file is the file itself, which main then parses.
 * ----------------------------------------------------------------------- */
static int _dummy_snapshot_sentinel;

int snapshot_init(void *pool, struct snapshot_t **snap, const char *prefix)
{
	(void)pool;
	(void)prefix;
	*snap = (struct snapshot_t *)&_dummy_snapshot_sentinel;
	return 0;
}
int snapshot_create(struct snapshot_t *snap, const char *file)
{
	(void)snap;
	(void)file;
	return 0;
}
void snapshot_remove_prefix(struct snapshot_t *snap, const char *prefix)
{
	(void)snap;
	(void)prefix;
}
void snapshot_terminate(struct snapshot_t *snap)
{
	(void)snap;
}
int snapshot_lookup_filename(struct snapshot_t *snap, const char *name,
			     char **out)
{
	(void)snap;
	*out = talloc_strdup(NULL, name);
	if (*out == NULL)
		return -1;
	return 0;
}
size_t snapshot_entry_count(struct snapshot_t *snap)
{
	(void)snap;
	return 0;
}
int snapshot_first(struct snapshot_t *snap, struct htable_iter *iter, int *fd,
		   const char **name)
{
	(void)snap;
	(void)iter;
	(void)fd;
	(void)name;
	return -1;
}
int snapshot_next(struct snapshot_t *snap, struct htable_iter *iter, int *fd,
		  const char **name)
{
	(void)snap;
	(void)iter;
	(void)fd;
	(void)name;
	return -1;
}
int snapshot_restore_entry(struct snapshot_t *snap, int fd, const char *name)
{
	(void)snap;
	(void)fd;
	(void)name;
	return 0;
}

/* -----------------------------------------------------------------------
 * Pull in the config subsystems that config.c depends on.  These files are
 * all in core_sources (not in common_dep), so there are no duplicate-symbol
 * issues when linking against test_base_deps.
 * ----------------------------------------------------------------------- */
#include "../src/ip-util.c"
#include "../src/config-ports.c"
#include "../src/subconfig.c"
#include "../src/config-kkdcp.c"
#include "../src/config-copy.c"
#include "../src/config.c"

/* -----------------------------------------------------------------------
 * Helper: write the test config to a temp file.
 *
 * phase == 0: named vhost has no extra fields (pure inheritance test)
 * phase == 1: named vhost overrides keepalive
 * ----------------------------------------------------------------------- */
/* the first lines of the configuration, such as its config-version */
static const char *config_header = "";

static void write_default_vhost(FILE *f, const char *srcdir)
{
	/* Default vhost — sets all fields under test */
	fprintf(f, "%s", config_header);
	fprintf(f,
		"auth = \"plain[%s/data/test1.passwd]\"\n"
		"tcp-port = 4443\n"
		"socket-file = /tmp/ocserv-inherit-test.sock\n"
		"server-cert = %s/certs/server-cert.pem\n"
		"server-key = %s/certs/server-key.pem\n"
		"device = vpns\n"
		"ipv4-network = 192.168.100.0\n"
		"ipv4-netmask = 255.255.255.0\n"
		"keepalive = 11111\n"
		"dpd = 2222\n"
		"idle-timeout = 3333\n"
		"cookie-timeout = 4444\n"
		"deny-roaming = true\n"
		"banner = test-inherit-banner\n"
		"default-domain = inherit.example.com\n"
		"rx-data-per-sec = 100000\n"
		"mtu = 1280\n"
		"server-stats-reset-time = 86400\n",
		srcdir, srcdir, srcdir);
}

static void write_config(const char *path, const char *srcdir, int phase)
{
	FILE *f = fopen(path, "w");
	if (f == NULL) {
		fprintf(stderr, "cannot open temp config %s\n", path);
		exit(1);
	}

	write_default_vhost(f, srcdir);
	fprintf(f, "\n");

	if (phase == 2) {
		/* Named vhost omits auth/cert/key entirely — all must be inherited
		 * from the default vhost via vhost_inherit_static_config. */
		fprintf(f, "[vhost:named]\n"
			   "ipv4-network = 192.168.101.0\n"
			   "ipv4-netmask = 255.255.255.0\n");
	} else {
		/* Named vhost — only the mandatory fields; everything else inherited */
		fprintf(f,
			"[vhost:named]\n"
			"auth = \"plain[%s/data/test1.passwd]\"\n"
			"server-cert = %s/certs/server-cert.pem\n"
			"server-key = %s/certs/server-key.pem\n"
			"ipv4-network = 192.168.101.0\n"
			"ipv4-netmask = 255.255.255.0\n",
			srcdir, srcdir, srcdir);

		if (phase == 1) {
			/* Override a single ReloadableConfig scalar */
			fprintf(f, "keepalive = 55555\n");
		}
	}

	fclose(f);
}

/* -----------------------------------------------------------------------
 * Assertion helpers
 * ----------------------------------------------------------------------- */
#define CHECK_EQ_U(label, got, want)                                        \
	do {                                                                \
		if ((got) != (unsigned)(want)) {                            \
			fprintf(stderr,                                     \
				"FAIL %s: expected %u got %u (line %d)\n",  \
				(label), (unsigned)(want), (unsigned)(got), \
				__LINE__);                                  \
			exit(1);                                            \
		}                                                           \
	} while (0)

#define CHECK_EQ_U64(label, got, want)                                       \
	do {                                                                 \
		if ((got) != (uint64_t)(want)) {                             \
			fprintf(stderr,                                      \
				"FAIL %s: expected %" PRIu64 " got %" PRIu64 \
				" (line %d)\n",                              \
				(label), (uint64_t)(want), (uint64_t)(got),  \
				__LINE__);                                   \
			exit(1);                                             \
		}                                                            \
	} while (0)

#define CHECK_STR(label, got, want)                                          \
	do {                                                                 \
		if ((got) == NULL || strcmp((got), (want)) != 0) {           \
			fprintf(stderr,                                      \
				"FAIL %s: expected \"%s\" got \"%s\" (line " \
				"%d)\n",                                     \
				(label), (want), (got) ? (got) : "(null)",   \
				__LINE__);                                   \
			exit(1);                                             \
		}                                                            \
	} while (0)

/* Assert all 10 inherited fields on the named vhost */
static void check_inherited(vhost_cfg_st *named)
{
	ReloadableConfig *c = named->config;

	CHECK_EQ_U("keepalive", c->keepalive, 11111);
	CHECK_EQ_U("dpd", c->dpd, 2222);
	CHECK_EQ_U("idle_timeout", c->idle_timeout, 3333);
	CHECK_EQ_U("cookie_timeout", c->cookie_timeout, 4444);
	CHECK_EQ_U("deny_roaming", c->deny_roaming, 1);
	CHECK_STR("banner", c->banner, "test-inherit-banner");
	CHECK_STR("default_domain", c->default_domain, "inherit.example.com");
	CHECK_EQ_U64("rx_per_sec", c->rx_per_sec,
		     100); /* stored in KB: 100000/1000 */
	CHECK_EQ_U("default_mtu", c->default_mtu, 1280);
	CHECK_EQ_U("stats_reset_time", named->static_config.stats_reset_time,
		   86400);
}

/* -----------------------------------------------------------------------
 * Multi-line options: write a config with the given options in the default
 * and named vhost sections, and check it both parsed and after a reload.
 * ----------------------------------------------------------------------- */
static void write_options_config(const char *path, const char *srcdir,
				 const char *default_opts,
				 const char *named_opts)
{
	FILE *f = fopen(path, "w");

	if (f == NULL) {
		fprintf(stderr, "cannot open temp config %s\n", path);
		exit(1);
	}

	write_default_vhost(f, srcdir);
	fprintf(f, "%s\n", default_opts);
	/* without @named_opts, a drop-in adds the named vhost */
	if (named_opts != NULL)
		fprintf(f,
			"[vhost:named]\n"
			"ipv4-network = 192.168.101.0\n"
			"ipv4-netmask = 255.255.255.0\n"
			"%s\n",
			named_opts);
	fclose(f);
}

typedef void (*options_check_fn)(vhost_cfg_st *defvhost, vhost_cfg_st *named);

/* the vhosts being checked, for checks of a vhost other than these two */
static struct list_head *checked_vconfig;

static void check_vhosts(struct list_head *vconfig, int reloaded,
			 options_check_fn check)
{
	vhost_cfg_st *defvhost = find_vhost(vconfig, NULL);
	vhost_cfg_st *named = find_vhost(vconfig, "named");

	if (defvhost == NULL || named == NULL || named->name == NULL) {
		fprintf(stderr, "FAIL: vhost not found (reloaded=%d)\n",
			reloaded);
		exit(1);
	}
	checked_vconfig = vconfig;
	check(defvhost, named);
}

static void parse_options(void *pool, struct list_head *vconfig,
			  const char *path)
{
	list_head_init(vconfig);
	if (vhost_add(pool, vconfig, NULL, 0) == NULL) {
		fprintf(stderr, "vhost_add failed\n");
		exit(1);
	}
	parse_cfg_file(pool, path, vconfig, 0);
}

static void check_options(void *pool, const char *path, const char *srcdir,
			  const char *default_opts, const char *named_opts,
			  options_check_fn check)
{
	struct list_head vconfig;

	write_options_config(path, srcdir, default_opts, named_opts);
	parse_options(pool, &vconfig, path);
	check_vhosts(&vconfig, 0, check);

	reload_cfg_file(pool, &vconfig, 0);
	check_vhosts(&vconfig, 1, check);

	clear_old_configs(&vconfig);
}

/* Start with @named_opts in the named vhost, change them to
 * @reload_named_opts and reload: @check must hold after the reload. */
static void check_options_reload(void *pool, const char *path,
				 const char *srcdir, const char *default_opts,
				 const char *named_opts,
				 const char *reload_named_opts,
				 options_check_fn check)
{
	struct list_head vconfig;

	write_options_config(path, srcdir, default_opts, named_opts);
	parse_options(pool, &vconfig, path);

	write_options_config(path, srcdir, default_opts, reload_named_opts);
	reload_cfg_file(pool, &vconfig, 0);
	check_vhosts(&vconfig, 1, check);

	clear_old_configs(&vconfig);
}

/* Parsing the configuration must fail, with an error containing @expect1 and
 * @expect2. parse_cfg_file() exits on a configuration error, so it runs in a
 * child. */
static void check_parse_fails(void *pool, const char *path, const char *srcdir,
			      const char *default_opts, const char *named_opts,
			      const char *label, const char *expect1,
			      const char *expect2)
{
	char *errpath = talloc_asprintf(pool, "%s.err", path);
	char err[4096];
	struct list_head vconfig;
	FILE *fp;
	size_t len;
	pid_t pid;
	int status;

	write_options_config(path, srcdir, default_opts, named_opts);

	pid = fork();
	if (pid < 0) {
		fprintf(stderr, "FAIL: fork failed\n");
		exit(1);
	}
	if (pid == 0) {
		if (freopen(errpath, "w", stderr) == NULL)
			_exit(2);
		list_head_init(&vconfig);
		if (vhost_add(pool, &vconfig, NULL, 0) == NULL)
			_exit(2);
		parse_cfg_file(pool, path, &vconfig, 0);
		_exit(0);
	}

	if (waitpid(pid, &status, 0) < 0) {
		fprintf(stderr, "FAIL: waitpid failed\n");
		exit(1);
	}

	fp = fopen(errpath, "r");
	len = fp ? fread(err, 1, sizeof(err) - 1, fp) : 0;
	err[len] = 0;
	if (fp)
		fclose(fp);
	unlink(errpath);

	if (!WIFEXITED(status) || WEXITSTATUS(status) != EXIT_FAILURE) {
		fprintf(stderr,
			"FAIL %s: expected exit status %d, got 0x%x\n%s", label,
			EXIT_FAILURE, (unsigned)status, err);
		exit(1);
	}
	if (strstr(err, expect1) == NULL || strstr(err, expect2) == NULL) {
		fprintf(stderr,
			"FAIL %s: expected an error containing \"%s\" and \"%s\", got:\n%s",
			label, expect1, expect2, err);
		exit(1);
	}
}

/* Parsing a configuration whose named vhost sets @option must fail, with an
 * error naming the option and the vhost. */
static void check_options_fail(void *pool, const char *path, const char *srcdir,
			       const char *default_opts, const char *named_opts,
			       const char *option)
{
	const char *quoted = talloc_asprintf(pool, "'%s'", option);

	check_parse_fails(pool, path, srcdir, default_opts, named_opts,
			  talloc_asprintf(pool, "%s in vhost:named", quoted),
			  quoted, "vhost:named");
}

static void check_list(const char *label, char **list, size_t size,
		       const char *value)
{
	CHECK_EQ_U(label, size, 1);
	CHECK_STR(label, list[0], value);
}

/* Each vhost has one value of every list option: its own, or the default
 * vhost's if it does not set the option. */
static void check_lists(vhost_cfg_st *named, const char *dns, const char *nbns,
			const char *route, const char *no_route,
			const char *split_dns, const char *custom_header,
			const char *included_header)
{
	ReloadableConfig *c = named->config;

	check_list("dns", c->network->dns, c->network->n_dns, dns);
	check_list("nbns", c->network->nbns, c->network->n_nbns, nbns);
	check_list("route", c->network->routes, c->network->n_routes, route);
	check_list("no-route", c->network->no_routes, c->network->n_no_routes,
		   no_route);
	check_list("split-dns", c->split_dns, c->n_split_dns, split_dns);
	check_list("custom-header", c->custom_header, c->n_custom_header,
		   custom_header);
	check_list("included-http-headers", c->included_http_headers,
		   c->n_included_http_headers, included_header);
}

static void check_default_lists(vhost_cfg_st *vhost)
{
	check_lists(vhost, "192.0.2.1", "192.0.2.3",
		    "198.51.100.1/255.255.255.255",
		    "198.51.100.3/255.255.255.255", "a.example.com", "X-A: 1",
		    "X-C: 3");
}

static void check_inherited_lists(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_default_lists(defvhost);
	check_default_lists(named);
}

static void check_replaced_lists(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_default_lists(defvhost);
	check_lists(named, "192.0.2.2", "192.0.2.4",
		    "198.51.100.2/255.255.255.255",
		    "198.51.100.4/255.255.255.255", "b.example.com", "X-B: 2",
		    "X-D: 4");
}

static void check_dns_spellings(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_list("default dns", defvhost->config->network->dns,
		   defvhost->config->network->n_dns, "192.0.2.1");
	check_list("named ipv6-dns", named->config->network->dns,
		   named->config->network->n_dns, "2001:db8::1");
	check_list("default nbns", defvhost->config->network->nbns,
		   defvhost->config->network->n_nbns, "192.0.2.3");
	check_list("named ipv4-nbns", named->config->network->nbns,
		   named->config->network->n_nbns, "192.0.2.4");
}

static void check_port(const char *label, const ReloadableConfig *c,
		       unsigned int port)
{
	CHECK_EQ_U(label, c->n_fw_ports, 1);
	CHECK_EQ_U(label, c->fw_ports[0]->port, port);
}

static void check_ports_inherited(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_port("default restrict-user-to-ports", defvhost->config, 443);
	check_port("named restrict-user-to-ports", named->config, 443);
}

static void check_ports_replaced(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_port("default restrict-user-to-ports", defvhost->config, 443);
	check_port("named restrict-user-to-ports", named->config, 53);
}

static void check_suffix(const char *label, const char *got, const char *want)
{
	size_t glen = got ? strlen(got) : 0, wlen = strlen(want);

	if (glen < wlen || strcmp(got + glen - wlen, want) != 0) {
		fprintf(stderr, "FAIL %s: expected \"...%s\" got \"%s\"\n",
			label, want, got ? got : "(null)");
		exit(1);
	}
}

static void check_certs(const char *label, vhost_cfg_st *vhost,
			const char *cert, const char *key)
{
	CHECK_EQ_U(label, vhost->static_config.cert_size, 1);
	check_suffix(label, vhost->static_config.cert[0], cert);
	CHECK_EQ_U(label, vhost->static_config.key_size, 1);
	check_suffix(label, vhost->static_config.key[0], key);
}

static void check_certs_replaced(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_certs("default certs", defvhost, "/server-cert.pem",
		    "/server-key.pem");
	check_certs("named certs", named, "/server-cert-secp521r1.pem",
		    "/server-key-secp521r1.pem");
}

static void check_plain_auth(const char *label, vhost_cfg_st *vhost,
			     unsigned int methods, const char *passwd)
{
	const plain_cfg_st *plain =
		(const plain_cfg_st *)vhost->static_config.auth[0].additional;

	CHECK_EQ_U(label, vhost->static_config.auth_methods, methods);
	CHECK_EQ_U(label, vhost->static_config.auth[0].type,
		   AUTH_TYPE_PLAIN | AUTH_TYPE_USERNAME_PASS);
	check_suffix(label, plain->passwd, passwd);
}

static void check_auth_replaced(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_plain_auth("default auth", defvhost, 1, "/test1.passwd");
	check_plain_auth("named auth", named, 1, "/test-group.passwd");
}

/* The authentication options of REQ-CONFIG-CFG-011. The default vhost sets
 * all three; acct is only checked when compiled in. */
#ifdef HAVE_PAM
#define AUTH_GROUP_ACCT "acct = \"pam\"\n"
#else
#define AUTH_GROUP_ACCT ""
#endif /* HAVE_PAM */

static void check_acct(const char *label, vhost_cfg_st *vhost, int has_acct)
{
	if (AUTH_GROUP_ACCT[0] == 0)
		return;

	CHECK_EQ_U(label, vhost->static_config.acct.amod != NULL, has_acct);
}

static void check_auth_group_default(vhost_cfg_st *defvhost)
{
	check_plain_auth("default auth", defvhost, 2, "/test1.passwd");
	check_acct("default acct", defvhost, 1);
}

static void check_auth_group_inherited(vhost_cfg_st *defvhost,
				       vhost_cfg_st *named)
{
	check_auth_group_default(defvhost);
	check_plain_auth("named auth", named, 2, "/test1.passwd");
	CHECK_EQ_U("named enable-auth", named->static_config.auth[1].type,
		   AUTH_TYPE_CERTIFICATE);
	check_acct("named acct", named, 1);
}

static void check_auth_group_own_auth(vhost_cfg_st *defvhost,
				      vhost_cfg_st *named)
{
	check_auth_group_default(defvhost);
	check_plain_auth("named auth", named, 1, "/test-group.passwd");
	check_acct("named acct", named, 0);
}

static void check_auth_group(void *pool, const char *path, const char *srcdir)
{
	const char *defaults =
		talloc_asprintf(pool,
				"enable-auth = \"certificate\"\n"
				"ca-cert = %s/certs/ca.pem\n"
				"cert-user-oid = 0.9.2342.19200300.100.1.1\n"
				"%s",
				srcdir, AUTH_GROUP_ACCT);
	const char *own_auth = talloc_asprintf(
		pool, "auth = \"plain[%s/data/test-group.passwd]\"\n", srcdir);

	check_options(pool, path, srcdir, defaults, "",
		      check_auth_group_inherited);
	check_options(pool, path, srcdir, defaults, own_auth,
		      check_auth_group_own_auth);

	/* without auth, the vhost may not set enable-auth or acct */
	check_options_fail(pool, path, srcdir, defaults,
			   "enable-auth = \"certificate\"\n", "enable-auth");
	if (AUTH_GROUP_ACCT[0] != 0)
		check_options_fail(pool, path, srcdir, defaults,
				   AUTH_GROUP_ACCT, "acct");

	/* the group is decided at startup; a reload does not change it */
	check_options_reload(pool, path, srcdir, defaults, "", own_auth,
			     check_auth_group_inherited);
	check_options_reload(pool, path, srcdir, defaults, "",
			     "enable-auth = \"certificate\"\n",
			     check_auth_group_inherited);
	check_options_reload(pool, path, srcdir, defaults, own_auth, "",
			     check_auth_group_own_auth);
}

#ifdef HAVE_GSSAPI
#define DEFAULT_KKDCP "kkdcp = \"/KdcProxy EXAMPLE.COM udp@127.0.0.1:88\"\n"
#define OWN_KKDCP "kkdcp = \"/KdcProxy2 EXAMPLE.COM udp@127.0.0.1:88\"\n"

static void check_kkdcp(const char *label, const ReloadableConfig *c,
			const char *url)
{
	CHECK_EQ_U(label, c->n_kkdcp, 1);
	CHECK_STR(label, c->kkdcp[0]->url, url);
}

static void check_kkdcp_inherited(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_kkdcp("default kkdcp", defvhost->config, "/KdcProxy");
	check_kkdcp("named kkdcp", named->config, "/KdcProxy");
}

static void check_kkdcp_replaced(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_kkdcp("default kkdcp", defvhost->config, "/KdcProxy");
	check_kkdcp("named kkdcp", named->config, "/KdcProxy2");
}

/* kkdcp is inherited on its own, whether or not the vhost sets auth, and
 * a reload applies a change to it (REQ-CONFIG-CFG-010) */
static void check_kkdcp_inheritance(void *pool, const char *path,
				    const char *srcdir)
{
	const char *own_auth = talloc_asprintf(
		pool, "auth = \"plain[%s/data/test-group.passwd]\"\n", srcdir);

	check_options(pool, path, srcdir, DEFAULT_KKDCP, "",
		      check_kkdcp_inherited);
	check_options(pool, path, srcdir, DEFAULT_KKDCP, own_auth,
		      check_kkdcp_inherited);
	check_options(pool, path, srcdir, DEFAULT_KKDCP, OWN_KKDCP,
		      check_kkdcp_replaced);
	check_options(pool, path, srcdir, DEFAULT_KKDCP,
		      talloc_asprintf(pool, "%s%s", own_auth, OWN_KKDCP),
		      check_kkdcp_replaced);

	check_options_reload(pool, path, srcdir, DEFAULT_KKDCP, "", OWN_KKDCP,
			     check_kkdcp_replaced);
	check_options_reload(pool, path, srcdir, DEFAULT_KKDCP, "",
			     talloc_asprintf(pool, "%s%s", own_auth, OWN_KKDCP),
			     check_kkdcp_replaced);
	check_options_reload(pool, path, srcdir, DEFAULT_KKDCP, OWN_KKDCP, "",
			     check_kkdcp_inherited);
}
#else
static void check_kkdcp_inheritance(void *pool, const char *path,
				    const char *srcdir)
{
}
#endif /* HAVE_GSSAPI */

#define DEFAULT_LISTS                  \
	"dns = 192.0.2.1\n"            \
	"nbns = 192.0.2.3\n"           \
	"route = 198.51.100.1/32\n"    \
	"no-route = 198.51.100.3/32\n" \
	"split-dns = a.example.com\n"  \
	"custom-header = X-A: 1\n"     \
	"included-http-headers = X-C: 3\n"

#define MANY_VALUES 200

static char *many_options(void *pool, const char *option, const char *prefix,
			  unsigned int first)
{
	char *str = talloc_strdup(pool, "");
	unsigned int i;

	for (i = 0; i < MANY_VALUES; i++)
		str = talloc_asprintf_append(str, "%s = %s%u\n", option, prefix,
					     first + i);
	if (str == NULL) {
		fprintf(stderr, "memory\n");
		exit(1);
	}
	return str;
}

static void check_many_values(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	ReloadableConfig *d = defvhost->config;
	ReloadableConfig *c = named->config;
	char want[32];
	unsigned int i;

	CHECK_EQ_U("default custom-header count", d->n_custom_header,
		   MANY_VALUES);
	CHECK_EQ_U("named custom-header count", c->n_custom_header,
		   MANY_VALUES);
	for (i = 0; i < MANY_VALUES; i++) {
		snprintf(want, sizeof(want), "X-H%u", i);
		CHECK_STR("default custom-header", d->custom_header[i], want);
		snprintf(want, sizeof(want), "X-H%u", MANY_VALUES + i);
		CHECK_STR("named custom-header", c->custom_header[i], want);
	}
}

static void check_group(const char *what, const ReloadableConfig *c,
			unsigned int i, const char *name, const char *label)
{
	const SelectGroup *group = c->select_groups[i];

	CHECK_STR(what, group->name, name);
	if (label != NULL) {
		CHECK_STR(what, group->label, label);
	} else if (group->label != NULL) {
		fprintf(stderr,
			"FAIL %s: expected no label for %s, got \"%s\"\n", what,
			name, group->label);
		exit(1);
	}
}

static void check_groups_default(const ReloadableConfig *d)
{
	CHECK_EQ_U("default groups", d->n_select_groups, 2);
	check_group("default groups", d, 0, "group1", "Label One");
	check_group("default groups", d, 1, "group2", NULL);
}

static void check_groups_inherited(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_groups_default(defvhost->config);
	CHECK_EQ_U("inherited groups", named->config->n_select_groups, 2);
	check_group("inherited groups", named->config, 0, "group1",
		    "Label One");
	check_group("inherited groups", named->config, 1, "group2", NULL);
}

static void check_groups_replaced(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_groups_default(defvhost->config);
	CHECK_EQ_U("replaced groups", named->config->n_select_groups, 2);
	check_group("replaced groups", named->config, 0, "group3",
		    "Label Three");
	check_group("replaced groups", named->config, 1, "group4", NULL);
}

static void check_groups_empty_label(vhost_cfg_st *defvhost,
				     vhost_cfg_st *named)
{
	CHECK_EQ_U("empty label", named->config->n_select_groups, 2);
	check_group("empty label", named->config, 0, "group1", NULL);
	check_group("empty label", named->config, 1, "group2", "Label Two");
	check_group("empty label", defvhost->config, 0, "group1", NULL);
}

static void check_many_groups(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	char want[32];
	unsigned int i;

	CHECK_EQ_U("default group count", defvhost->config->n_select_groups,
		   MANY_VALUES);
	CHECK_EQ_U("named group count", named->config->n_select_groups,
		   MANY_VALUES);
	for (i = 0; i < MANY_VALUES; i++) {
		snprintf(want, sizeof(want), "g%u", i);
		check_group("default groups", defvhost->config, i, want, NULL);
		snprintf(want, sizeof(want), "g%u", MANY_VALUES + i);
		check_group("named groups", named->config, i, want, NULL);
	}
}

static void check_groups_auto_selected(vhost_cfg_st *defvhost,
				       vhost_cfg_st *named)
{
	CHECK_EQ_U("default auto groups", defvhost->config->n_select_groups, 2);
	check_group("default auto groups", defvhost->config, 0, "auto1", NULL);
	check_group("default auto groups", defvhost->config, 1, "auto2", NULL);
	CHECK_EQ_U("named auto groups", named->config->n_select_groups, 2);
	check_group("named auto groups", named->config, 0, "auto1", NULL);
	check_group("named auto groups", named->config, 1, "auto2", NULL);
}

/* -----------------------------------------------------------------------
 * List reset (REQ-CONFIG-CFG-014): an empty value clears an option that
 * may be given multiple times.
 * ----------------------------------------------------------------------- */
#ifdef HAVE_GSSAPI
#define CLEAR_KKDCP "kkdcp =\n"

static void check_no_kkdcp(const ReloadableConfig *d, const ReloadableConfig *c)
{
	check_kkdcp("default kkdcp", d, "/KdcProxy");
	CHECK_EQ_U("cleared kkdcp", c->n_kkdcp, 0);
}
#else
#define DEFAULT_KKDCP ""
#define CLEAR_KKDCP ""

static void check_no_kkdcp(const ReloadableConfig *d, const ReloadableConfig *c)
{
}
#endif /* HAVE_GSSAPI */

/* the values given after the empty one replace the ones before it */
static void check_reset_in_default(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	vhost_cfg_st *v[] = { defvhost, named };
	unsigned int i;

	for (i = 0; i < 2; i++) {
		ReloadableConfig *c = v[i]->config;

		check_list("route after reset", c->network->routes,
			   c->network->n_routes,
			   "198.51.100.2/255.255.255.255");
		check_list("dns after reset", c->network->dns,
			   c->network->n_dns, "192.0.2.2");
	}
}

static void check_static_reset_in_default(vhost_cfg_st *defvhost,
					  vhost_cfg_st *named)
{
	check_certs("default certs after reset", defvhost,
		    "/server-cert-secp521r1.pem", "/server-key-secp521r1.pem");
	check_certs("named certs after reset", named,
		    "/server-cert-secp521r1.pem", "/server-key-secp521r1.pem");
	check_plain_auth("default auth after reset", defvhost, 1,
			 "/test-group.passwd");
	check_plain_auth("named auth after reset", named, 1,
			 "/test-group.passwd");
}

static void check_enable_auth_reset(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_plain_auth("default auth, enable-auth cleared", defvhost, 1,
			 "/test1.passwd");
	check_plain_auth("named auth, enable-auth cleared", named, 1,
			 "/test1.passwd");
}

/* a named vhost that clears every list option has none of the default's */
static void check_cleared_in_named(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	ReloadableConfig *c = named->config;

	check_default_lists(defvhost);
	check_groups_default(defvhost->config);
	check_port("default restrict-user-to-ports", defvhost->config, 443);

	CHECK_EQ_U("cleared dns", c->network->n_dns, 0);
	CHECK_EQ_U("cleared nbns", c->network->n_nbns, 0);
	CHECK_EQ_U("cleared route", c->network->n_routes, 0);
	CHECK_EQ_U("cleared no-route", c->network->n_no_routes, 0);
	CHECK_EQ_U("cleared split-dns", c->n_split_dns, 0);
	CHECK_EQ_U("cleared custom-header", c->n_custom_header, 0);
	CHECK_EQ_U("cleared included-http-headers", c->n_included_http_headers,
		   0);
	CHECK_EQ_U("cleared select-group", c->n_select_groups, 0);
	CHECK_EQ_U("cleared restrict-user-to-ports", c->n_fw_ports, 0);
	check_no_kkdcp(defvhost->config, c);
}

/* clearing in a later section of the same vhost clears what an earlier
 * section gave, and does not affect another vhost */
static void check_cleared_across_sections(vhost_cfg_st *defvhost,
					  vhost_cfg_st *named)
{
	vhost_cfg_st *other = find_vhost(checked_vconfig, "other");

	if (other == NULL || other->name == NULL) {
		fprintf(stderr, "FAIL: vhost 'other' not found\n");
		exit(1);
	}
	check_default_lists(defvhost);
	check_default_lists(other);
	CHECK_EQ_U("route cleared in a later section",
		   named->config->network->n_routes, 0);
}

/* an empty value of an option that takes a single value stays ignored */
static void check_scalars_kept(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	CHECK_EQ_U("keepalive after empty value", defvhost->config->keepalive,
		   10);
	CHECK_STR("banner after empty value", defvhost->config->banner,
		  "kept-banner");
	CHECK_EQ_U("named keepalive after empty value",
		   named->config->keepalive, 10);
}

/* without config-version = 2, empty values keep the handling of 1.6.1 */
static void check_empty_kept_v1(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	vhost_cfg_st *v[] = { defvhost, named };
	unsigned int i;

	for (i = 0; i < 2; i++) {
		ReloadableConfig *c = v[i]->config;

		check_list("route after empty value", c->network->routes,
			   c->network->n_routes,
			   "198.51.100.1/255.255.255.255");
		check_port("restrict-user-to-ports after empty value", c, 443);
		CHECK_EQ_U("dns values", c->network->n_dns, 2);
		CHECK_STR("dns", c->network->dns[0], "192.0.2.1");
		CHECK_STR("dns empty value", c->network->dns[1], "");
	}
}

static void check_v1_compatibility(void *pool, const char *path,
				   const char *srcdir, const char *header)
{
	config_header = header;

	check_options(pool, path, srcdir,
		      "route = 198.51.100.1/32\n"
		      "route = \"\"\n"
		      "restrict-user-to-ports = \"tcp(443)\"\n"
		      "restrict-user-to-ports = \"\"\n"
		      "dns = 192.0.2.1\n"
		      "dns =\n",
		      "route = \"\"\n"
		      "restrict-user-to-ports = \"\"\n",
		      check_empty_kept_v1);
	check_parse_fails(pool, path, srcdir, "route =\n", "",
			  "route = without config-version 2",
			  "missing a /prefix", "route");
	config_header = "";
}

static void check_config_version(void *pool, const char *path,
				 const char *srcdir)
{
	check_v1_compatibility(pool, path, srcdir, "");
	check_v1_compatibility(pool, path, srcdir, "config-version = 1\n");

	config_header = "config-version = 3\n";
	check_parse_fails(pool, path, srcdir, "", "", "config-version = 3",
			  "'config-version'", "3");
	config_header = "";
	check_parse_fails(pool, path, srcdir, "config-version = 2\n", "",
			  "config-version after another option",
			  "'config-version'", "first option");
	config_header = "config-version = 2\n";
	check_parse_fails(pool, path, srcdir, "", "config-version = 2\n",
			  "config-version in a vhost section",
			  "'config-version'", "virtual host");
	config_header = "";
}

/* -----------------------------------------------------------------------
 * Drop-ins (REQ-CONFIG-INIT-005, REQ-CONFIG-INIT-006): the files of
 * <configuration file>.d/ are parsed after it with config-version = 2.
 * ----------------------------------------------------------------------- */
#define NAMED_DROPIN                     \
	"[vhost:named]\n"                \
	"ipv4-network = 192.168.101.0\n" \
	"ipv4-netmask = 255.255.255.0\n"
#define FATAL_LINE "route = not-a-route\n"

static void remove_dropins(void *pool, const char *path)
{
	char *cmd =
		talloc_asprintf(pool, "rm -rf '%s.d' '%s.target'", path, path);

	if (cmd == NULL || system(cmd) != 0) {
		fprintf(stderr, "FAIL: cannot remove %s.d\n", path);
		exit(1);
	}
}

/* starts an empty drop-in directory for the configuration at @path */
static void new_dropins(void *pool, const char *path)
{
	remove_dropins(pool, path);
	if (mkdir(talloc_asprintf(pool, "%s.d", path), 0700) != 0) {
		fprintf(stderr, "FAIL: cannot create %s.d\n", path);
		exit(1);
	}
}

static void write_file(const char *file, const char *content)
{
	FILE *f = fopen(file, "w");

	if (f == NULL || fputs(content, f) < 0 || fclose(f) != 0) {
		fprintf(stderr, "FAIL: cannot write %s\n", file);
		exit(1);
	}
}

static void add_dropin(void *pool, const char *path, const char *name,
		       const char *content)
{
	write_file(talloc_asprintf(pool, "%s.d/%s", path, name), content);
}

static void check_dropin_keepalive(const char *label, vhost_cfg_st *defvhost,
				   vhost_cfg_st *named, unsigned int want)
{
	CHECK_EQ_U(label, defvhost->config->keepalive, want);
	CHECK_EQ_U(label, named->config->keepalive, want);
}

static void check_dropin_order(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_dropin_keepalive("keepalive of the last drop-in", defvhost, named,
			       30);
}

static void check_dropin_link(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_dropin_keepalive("keepalive of a linked drop-in", defvhost, named,
			       40);
}

static void check_dropin_skipped(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_dropin_keepalive("keepalive with skipped entries", defvhost,
			       named, 50);
}

static void check_dropins_unread(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	check_dropin_keepalive("keepalive without config-version 2", defvhost,
			       named, 11111);
}

static void check_dropin_route(vhost_cfg_st *defvhost, vhost_cfg_st *named)
{
	vhost_cfg_st *v[] = { defvhost, named };
	unsigned int i;

	for (i = 0; i < 2; i++)
		check_list("route of a drop-in", v[i]->config->network->routes,
			   v[i]->config->network->n_routes,
			   "198.51.100.2/255.255.255.255");
}

static void check_dropin_fails(void *pool, const char *path, const char *srcdir,
			       const char *named_opts, const char *name,
			       const char *content, const char *expect)
{
	new_dropins(pool, path);
	add_dropin(pool, path, name, content);
	check_parse_fails(pool, path, srcdir, "", named_opts,
			  talloc_asprintf(pool, "drop-in %s", name), name,
			  expect);
}

static void check_dropins(void *pool, const char *path, const char *srcdir)
{
	const char *leftovers[] = { "x.conf~", "x.conf.bak", ".x.conf.swp",
				    "x.conf.rpmnew", "x.conf.dpkg-dist" };
	const char *target = talloc_asprintf(pool, "%s.target", path);
	unsigned int i;

	config_header = "config-version = 2\n";

	/* (a), (b): in name order, whatever the order of creation; the
	 * named vhost is added by a drop-in */
	new_dropins(pool, path);
	add_dropin(pool, path, "60-b.conf", "keepalive = 30\n");
	add_dropin(pool, path, "50-a.conf", "keepalive = 20\n");
	add_dropin(pool, path, "90-named.conf", NAMED_DROPIN);
	check_options(pool, path, srcdir, "", NULL, check_dropin_order);

	/* (c) */
	new_dropins(pool, path);
	add_dropin(pool, path, "50-routes.conf",
		   "route =\nroute = 198.51.100.2/32\n");
	add_dropin(pool, path, "90-named.conf", NAMED_DROPIN);
	check_options(pool, path, srcdir, "route = 198.51.100.1/32\n", NULL,
		      check_dropin_route);

	/* (d) */
	new_dropins(pool, path);
	write_file(target, "keepalive = 40\n");
	if (symlink(target, talloc_asprintf(pool, "%s.d/50-link.conf", path)) !=
	    0) {
		fprintf(stderr, "FAIL: cannot create a symbolic link: %s\n",
			strerror(errno));
		exit(1);
	}
	add_dropin(pool, path, "90-named.conf", NAMED_DROPIN);
	check_options(pool, path, srcdir, "", NULL, check_dropin_link);

	/* (e) */
	new_dropins(pool, path);
	for (i = 0; i < sizeof(leftovers) / sizeof(leftovers[0]); i++)
		add_dropin(pool, path, leftovers[i], FATAL_LINE);
	if (mkdir(talloc_asprintf(pool, "%s.d/y.conf", path), 0700) != 0 ||
	    mkfifo(talloc_asprintf(pool, "%s.d/f.conf", path), 0600) != 0 ||
	    symlink(talloc_asprintf(pool, "%s.missing", path),
		    talloc_asprintf(pool, "%s.d/z.conf", path)) != 0) {
		fprintf(stderr, "FAIL: cannot create the skipped entries\n");
		exit(1);
	}
	add_dropin(pool, path, "50-ok.conf", "keepalive = 50\n");
	add_dropin(pool, path, "90-named.conf", NAMED_DROPIN);
	check_options(pool, path, srcdir, "", NULL, check_dropin_skipped);

	/* (f) */
	check_dropin_fails(pool, path, srcdir, NULL, "50-bad.conf",
			   "this is not an option\n", "config file error");
	check_dropin_fails(pool, path, srcdir, NULL, "50-bad.conf",
			   "restrict-user-to-ports = \"bogus(1)\"\n",
			   "config file error");

	/* REQ-CONFIG-INIT-006: no option outside a section after a vhost */
	check_dropin_fails(pool, path, srcdir, "", "50-global.conf",
			   "dns = 192.0.2.9\n", "'dns'");
	new_dropins(pool, path);
	add_dropin(pool, path, "10-named.conf", NAMED_DROPIN);
	add_dropin(pool, path, "20-global.conf", "dns = 192.0.2.9\n");
	check_parse_fails(pool, path, srcdir, "", NULL,
			  "drop-in after a drop-in with a vhost",
			  "20-global.conf", "'dns'");
	check_dropin_fails(pool, path, srcdir, NULL, "50-version.conf",
			   "config-version = 2\n", "'config-version'");

	/* (g) */
	config_header = "";
	new_dropins(pool, path);
	add_dropin(pool, path, "50-bad.conf", FATAL_LINE);
	check_options(pool, path, srcdir, "", "", check_dropins_unread);

	remove_dropins(pool, path);
}

/* The cases of REQ-CONFIG-CFG-014, with config-version = 2 */
static void check_list_reset(void *pool, const char *path, const char *srcdir)
{
	const char *auth_defaults =
		talloc_asprintf(pool,
				"enable-auth = \"certificate\"\n"
				"ca-cert = %s/certs/ca.pem\n"
				"cert-user-oid = 0.9.2342.19200300.100.1.1\n"
				"enable-auth =\n",
				srcdir);

	config_header = "config-version = 2\n";

	/* (a) in the default vhost, with both spellings of an empty value */
	check_options(pool, path, srcdir,
		      "route = 198.51.100.1/32\n"
		      "route =\n"
		      "route = 198.51.100.2/32\n"
		      "dns = 192.0.2.1\n"
		      "dns = \"\"\n"
		      "dns = 192.0.2.2\n",
		      "", check_reset_in_default);
	check_options(pool, path, srcdir,
		      "route = 198.51.100.1/32\n"
		      "route = \"\"\n"
		      "route = 198.51.100.2/32\n"
		      "dns = 192.0.2.1\n"
		      "dns =\n"
		      "dns = 192.0.2.2\n",
		      "", check_reset_in_default);
	check_options(
		pool, path, srcdir,
		talloc_asprintf(
			pool,
			"server-cert =\n"
			"server-key = \"\"\n"
			"server-cert = %s/certs/server-cert-secp521r1.pem\n"
			"server-key = %s/certs/server-key-secp521r1.pem\n"
			"auth =\n"
			"auth = \"plain[%s/data/test-group.passwd]\"\n",
			srcdir, srcdir, srcdir),
		"", check_static_reset_in_default);
	check_options(pool, path, srcdir, auth_defaults, "",
		      check_enable_auth_reset);

	/* (b) in a named vhost, the cleared options are not inherited */
	check_options(pool, path, srcdir,
		      talloc_asprintf(pool,
				      DEFAULT_LISTS
				      "select-group = group1[Label One]\n"
				      "select-group = group2\n"
				      "restrict-user-to-ports = \"tcp(443)\"\n"
				      "%s",
				      DEFAULT_KKDCP),
		      talloc_asprintf(pool,
				      "ipv6-dns =\n"
				      "nbns = \"\"\n"
				      "route =\n"
				      "no-route = \"\"\n"
				      "split-dns =\n"
				      "custom-header = \"\"\n"
				      "included-http-headers =\n"
				      "select-group = \"\"\n"
				      "restrict-user-to-ports =\n"
				      "%s",
				      CLEAR_KKDCP),
		      check_cleared_in_named);

	/* (c), (f) */
	check_options(pool, path, srcdir, DEFAULT_LISTS,
		      "route = 198.51.100.5/32\n"
		      "[vhost:other]\n"
		      "ipv4-network = 192.168.102.0\n"
		      "ipv4-netmask = 255.255.255.0\n"
		      "[vhost:named]\n"
		      "route =\n",
		      check_cleared_across_sections);

	/* (d) a vhost cleared of its authentication or certificates is
	 * misconfigured */
	check_options_fail(pool, path, srcdir, "", "auth =\n", "auth");
	check_options_fail(pool, path, srcdir, "",
			   "server-cert =\nserver-key =\n", "server-cert");

	/* (e) */
	check_options(pool, path, srcdir,
		      "keepalive = 10\n"
		      "keepalive = \"\"\n"
		      "banner = kept-banner\n"
		      "banner = \"\"\n",
		      "", check_scalars_kept);
	config_header = "";
}

int main(void)
{
	void *pool;
	struct list_head vconfig;
	vhost_cfg_st *named;
	char tmpfile[256];
	const char *srcdir;
	static char auto1[] = "auto1", auto2[] = "auto2";
	static char *auto_groups[] = { auto1, auto2 };

	srcdir = getenv("srcdir");
	if (srcdir == NULL)
		srcdir = ".";

	snprintf(tmpfile, sizeof(tmpfile), "/tmp/ocserv-inherit-test-%d.conf",
		 (int)getpid());

	pool = talloc_new(NULL);
	if (pool == NULL) {
		fprintf(stderr, "talloc_new failed\n");
		exit(1);
	}

	/* Initialise the snapshot subsystem (needed by parse_cfg_file) */
	if (snapshot_init(pool, &config_snapshot, "/tmp/ocserv_ci_") < 0) {
		fprintf(stderr, "snapshot_init failed\n");
		exit(1);
	}

	/* ----------------------------------------------------------------
	 * Phase 1: pure inheritance — named vhost sets nothing extra.
	 * ---------------------------------------------------------------- */
	write_config(tmpfile, srcdir, 0);

	list_head_init(&vconfig);
	/* pre-create default vhost — parse_cfg_file requires it */
	if (vhost_add(pool, &vconfig, NULL, 0) == NULL) {
		fprintf(stderr, "vhost_add failed\n");
		exit(1);
	}
	strlcpy(cfg_file, tmpfile, sizeof(cfg_file));
	parse_cfg_file(pool, tmpfile, &vconfig, 0);

	named = find_vhost(&vconfig, "named");
	if (named == NULL || named->name == NULL) {
		fprintf(stderr, "FAIL: named vhost not found after parse\n");
		exit(1);
	}

	check_inherited(named);

	/* Named vhost must have its own network, not the default's */
	if (named->config->network->ipv4 == NULL ||
	    strcmp(named->config->network->ipv4, "192.168.101.0") != 0) {
		fprintf(stderr,
			"FAIL: named vhost ipv4 not overridden: got %s\n",
			named->config->network->ipv4 ?
				named->config->network->ipv4 :
				"(null)");
		exit(1);
	}

	clear_old_configs(&vconfig);

	/* ----------------------------------------------------------------
	 * Phase 2: override — named vhost explicitly sets keepalive.
	 * ---------------------------------------------------------------- */
	write_config(tmpfile, srcdir, 1);

	list_head_init(&vconfig);
	if (vhost_add(pool, &vconfig, NULL, 0) == NULL) {
		fprintf(stderr, "vhost_add failed\n");
		exit(1);
	}
	parse_cfg_file(pool, tmpfile, &vconfig, 0);

	named = find_vhost(&vconfig, "named");
	if (named == NULL || named->name == NULL) {
		fprintf(stderr,
			"FAIL: named vhost not found after override parse\n");
		exit(1);
	}

	/* keepalive must be overridden */
	CHECK_EQ_U("keepalive-override", named->config->keepalive, 55555);

	/* All other fields must still be inherited */
	CHECK_EQ_U("dpd-after-override", named->config->dpd, 2222);
	CHECK_EQ_U("idle_timeout-after-override", named->config->idle_timeout,
		   3333);
	CHECK_STR("banner-after-override", named->config->banner,
		  "test-inherit-banner");
	CHECK_STR("default_domain-after-override",
		  named->config->default_domain, "inherit.example.com");

	clear_old_configs(&vconfig);

	/* ----------------------------------------------------------------
	 * Phase 3: reload — verify inheritance survives a SIGHUP-style reload.
	 * ---------------------------------------------------------------- */
	write_config(tmpfile, srcdir, 0);

	list_head_init(&vconfig);
	if (vhost_add(pool, &vconfig, NULL, 0) == NULL) {
		fprintf(stderr, "vhost_add failed\n");
		exit(1);
	}
	parse_cfg_file(pool, tmpfile, &vconfig, 0);

	reload_cfg_file(pool, &vconfig, 0);

	named = find_vhost(&vconfig, "named");
	if (named == NULL || named->name == NULL) {
		fprintf(stderr, "FAIL: named vhost not found after reload\n");
		exit(1);
	}

	check_inherited(named);

	clear_old_configs(&vconfig);

	/* ----------------------------------------------------------------
	 * Phase 4: static_cfg_st inheritance — named vhost omits auth,
	 * cert, and key entirely; they must be inherited from the default.
	 * ---------------------------------------------------------------- */
	write_config(tmpfile, srcdir, 2);

	list_head_init(&vconfig);
	if (vhost_add(pool, &vconfig, NULL, 0) == NULL) {
		fprintf(stderr, "vhost_add failed\n");
		exit(1);
	}
	parse_cfg_file(pool, tmpfile, &vconfig, 0);

	named = find_vhost(&vconfig, "named");
	if (named == NULL || named->name == NULL) {
		fprintf(stderr,
			"FAIL: named vhost not found in static-inherit phase\n");
		exit(1);
	}

	/* cert and key must have been inherited from the default vhost */
	if (named->static_config.cert_size == 0 ||
	    named->static_config.cert == NULL ||
	    named->static_config.cert[0] == NULL) {
		fprintf(stderr,
			"FAIL static-inherit: cert not inherited (cert_size=%zu)\n",
			named->static_config.cert_size);
		exit(1);
	}
	if (named->static_config.key_size == 0 ||
	    named->static_config.key == NULL ||
	    named->static_config.key[0] == NULL) {
		fprintf(stderr,
			"FAIL static-inherit: key not inherited (key_size=%zu)\n",
			named->static_config.key_size);
		exit(1);
	}

	/* auth must have been inherited */
	if (named->static_config.auth_methods == 0 ||
	    named->static_config.auth[0].enabled == 0) {
		fprintf(stderr,
			"FAIL static-inherit: auth not inherited (auth_methods=%u)\n",
			named->static_config.auth_methods);
		exit(1);
	}

	/* reloadable fields must still be inherited normally */
	check_inherited(named);

	clear_old_configs(&vconfig);

	/* ----------------------------------------------------------------
	 * Phase 5: multi-line options are inherited when the named vhost
	 * does not set them, and replaced as a whole when it does.
	 * ---------------------------------------------------------------- */
	check_options(pool, tmpfile, srcdir, DEFAULT_LISTS, "",
		      check_inherited_lists);

	check_options(pool, tmpfile, srcdir, DEFAULT_LISTS,
		      "dns = 192.0.2.2\n"
		      "nbns = 192.0.2.4\n"
		      "route = 198.51.100.2/32\n"
		      "no-route = 198.51.100.4/32\n"
		      "split-dns = b.example.com\n"
		      "custom-header = X-B: 2\n"
		      "included-http-headers = X-D: 4\n",
		      check_replaced_lists);

	check_options(pool, tmpfile, srcdir, DEFAULT_LISTS,
		      "ipv6-dns = 2001:db8::1\n"
		      "ipv4-nbns = 192.0.2.4\n",
		      check_dns_spellings);

	check_options(pool, tmpfile, srcdir,
		      many_options(pool, "custom-header", "X-H", 0),
		      many_options(pool, "custom-header", "X-H", MANY_VALUES),
		      check_many_values);

	/* ----------------------------------------------------------------
	 * Phase 6: select-group is inherited with its labels, unless the
	 * named vhost sets its own, which replaces the inherited list.
	 * ---------------------------------------------------------------- */
	check_options(pool, tmpfile, srcdir,
		      "select-group = group1[Label One]\n"
		      "select-group = group2\n",
		      "", check_groups_inherited);

	check_options(pool, tmpfile, srcdir,
		      "select-group = group1[Label One]\n"
		      "select-group = group2\n",
		      "select-group = group3[Label Three]\n"
		      "select-group = group4\n",
		      check_groups_replaced);

	check_options(pool, tmpfile, srcdir,
		      "select-group = group1[]\n"
		      "select-group = group2[Label Two]\n",
		      "", check_groups_empty_label);

	check_options(pool, tmpfile, srcdir,
		      many_options(pool, "select-group", "g", 0),
		      many_options(pool, "select-group", "g", MANY_VALUES),
		      check_many_groups);

	/* auto-select-group discovers the groups, and labels of a previous
	 * select-group list do not apply to them. */
	plain_auth_group_list = auto_groups;
	plain_auth_group_list_size = 2;
	check_options(pool, tmpfile, srcdir,
		      "select-group = group1[Label One]\n"
		      "auto-select-group = true\n",
		      talloc_asprintf(
			      pool, "auth = \"plain[%s/data/test1.passwd]\"\n",
			      srcdir),
		      check_groups_auto_selected);

	/* ----------------------------------------------------------------
	 * Phase 7: the same rule for restrict-user-to-ports and for the
	 * non-reloadable options that may be given multiple times.
	 * ---------------------------------------------------------------- */
	check_options(pool, tmpfile, srcdir,
		      "restrict-user-to-ports = \"tcp(443)\"\n", "",
		      check_ports_inherited);
	check_options(pool, tmpfile, srcdir,
		      "restrict-user-to-ports = \"tcp(443)\"\n",
		      "restrict-user-to-ports = \"udp(53)\"\n",
		      check_ports_replaced);

	check_options(
		pool, tmpfile, srcdir, "",
		talloc_asprintf(
			pool,
			"server-cert = %s/certs/server-cert-secp521r1.pem\n"
			"server-key = %s/certs/server-key-secp521r1.pem\n",
			srcdir, srcdir),
		check_certs_replaced);

	check_options(
		pool, tmpfile, srcdir, "",
		talloc_asprintf(pool,
				"auth = \"plain[%s/data/test-group.passwd]\"\n",
				srcdir),
		check_auth_replaced);

	check_auth_group(pool, tmpfile, srcdir);
	check_kkdcp_inheritance(pool, tmpfile, srcdir);

	/* ----------------------------------------------------------------
	 * Phase 8: with config-version = 2, an empty value clears an option
	 * that may be given multiple times (REQ-CONFIG-CFG-014); without it,
	 * empty values keep their old handling (REQ-CONFIG-INIT-004).
	 * ---------------------------------------------------------------- */
	check_list_reset(pool, tmpfile, srcdir);
	check_config_version(pool, tmpfile, srcdir);

	/* ----------------------------------------------------------------
	 * Phase 9: drop-ins (REQ-CONFIG-INIT-005, REQ-CONFIG-INIT-006).
	 * ---------------------------------------------------------------- */
	check_dropins(pool, tmpfile, srcdir);

	unlink(tmpfile);
	talloc_free(pool);

	fprintf(stderr, "config-inherit: all checks passed\n");
	return 0;
}
