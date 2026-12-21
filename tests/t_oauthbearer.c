/* The OAUTHBEARER (RFC 7628) and XOAUTH2 mechanisms.
 *
 * The server is driven with raw client messages, to check the parsers
 * and what the SASL_CB_SERVER_BEARER callback sees and returns.
 * Then the client and server run full exchanges, for a good token and a
 * bad one.
 *
 * Plugins come from T_PLUGINDIR, or the build tree.  The test's own
 * validator plugin, libtvalidator, comes from the tests' .libs.
 *
 * Exit status: 0 on success, 1 on failure.
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

static int failures = 0;

#define CHECK(what, cond) do {					\
	if (cond) printf("PASS: %s\n", what);			\
	else { printf("FAIL: %s (line %d)\n", what, __LINE__);	\
	       failures++; }					\
    } while (0)

/* What the callback saw last */
static struct {
    int called;
    char mech[32];
    char authzid[64];
    int have_authzid;
    char token[64];
    unsigned tokenlen;
    char host[64];
    unsigned port;
    char kvpairs[128];		/* "key=value;" for each */
} seen;

/* Tokens: "good" is alice's; "tryagain" can't be checked now;
   "scoped" lacks a scope; anything else is invalid. */
static int t_oauthbearer(sasl_conn_t *conn __attribute__((unused)),
			 void *context __attribute__((unused)),
			 const sasl_bearer_request_t *req,
			 sasl_bearer_result_t *res)
{
    const sasl_bearer_kvpair_t *kv;

    memset(&seen, 0, sizeof(seen));
    seen.called = 1;
    if (req->mech) snprintf(seen.mech, sizeof(seen.mech), "%s", req->mech);
    if (req->authzid) {
	seen.have_authzid = 1;
	snprintf(seen.authzid, sizeof(seen.authzid), "%s", req->authzid);
    }
    snprintf(seen.token, sizeof(seen.token), "%s", req->token);
    seen.tokenlen = req->tokenlen;
    if (req->host) snprintf(seen.host, sizeof(seen.host), "%s", req->host);
    seen.port = req->port;
    if (SASL_HAS_MEMBER(sasl_bearer_request_t, req, kvpairs)) {
	for (kv = req->kvpairs; kv->key; kv++) {
	    size_t n = strlen(seen.kvpairs);
	    snprintf(seen.kvpairs + n, sizeof(seen.kvpairs) - n, "%s=%s;",
		     kv->key, kv->value);
	}
    }

    if (!strcmp(req->token, "good")) {
	res->user = "alice";
	return SASL_OK;
    }
    if (!strcmp(req->token, "tryagain")) {
	return SASL_TRYAGAIN;
    }
    if (!strcmp(req->token, "scoped")) {
	res->status = "insufficient_scope";
	res->scope = "mail \"read\"";
    }
    return SASL_BADAUTH;
}

static const char *plugindir;
static char pluginpath[4096];

/* The bearer_validator option, if set */
static const char *validator_opt = NULL;

/* What the validator plugin saw last, and whether its strings are freed */
static struct {
    int called;
    char mech[32];
    int freed;
} vseen;

/* Whether validator_free was called */
static int validator_freed = 0;

/* A validator plugin.  Its tokens: "vgood" is carol's; "vscoped" lacks a
   scope; anything else is invalid.  Its strings are allocated, and freed
   by result_free, so the library must use copies of them. */
static int t_validate(void *glob_context __attribute__((unused)),
		      sasl_server_params_t *sparams __attribute__((unused)),
		      const sasl_bearer_request_t *req,
		      sasl_bearer_result_t *res)
{
    memset(&vseen, 0, sizeof(vseen));
    vseen.called = 1;
    snprintf(vseen.mech, sizeof(vseen.mech), "%s", req->mech);

    if (!strcmp(req->token, "vgood")) {
	res->user = strdup("carol");
	return res->user ? SASL_OK : SASL_NOMEM;
    }
    if (!strcmp(req->token, "vscoped")) {
	res->status = strdup("insufficient_scope");
	res->scope = strdup("calendar");
    }
    if (!strcmp(req->token, "vtryagain")) {
	return SASL_TRYAGAIN;
    }
    return SASL_BADAUTH;
}

static void t_validator_free(void *glob_context __attribute__((unused)),
			     const sasl_utils_t *utils __attribute__((unused)))
{
    validator_freed = 1;
}

static void t_result_free(void *glob_context __attribute__((unused)),
			  sasl_server_params_t *sparams __attribute__((unused)),
			  sasl_bearer_result_t *res)
{
    /* scribble over them first, so that using them shows */
    if (res->user) memset((char *) res->user, 'X', strlen(res->user));
    if (res->status) memset((char *) res->status, 'X', strlen(res->status));
    if (res->scope) memset((char *) res->scope, 'X', strlen(res->scope));
    free((char *) res->user);
    free((char *) res->status);
    free((char *) res->scope);
    res->user = res->status = res->scope = NULL;
    vseen.freed = 1;
}

static sasl_bearer_validator_plug_t t_validator = {
    0, 0, NULL, "testval", &t_validator_free, &t_validate, &t_result_free,
    NULL, NULL
};

/* Validators that are refused when they're added */
static sasl_bearer_validator_plug_t t_no_validate = {
    0, 0, NULL, "novalidate", &t_validator_free, NULL, NULL, NULL, NULL
};
static sasl_bearer_validator_plug_t t_no_name = {
    0, 0, NULL, NULL, &t_validator_free, &t_validate, NULL, NULL, NULL
};

static int t_old_init(const sasl_utils_t *utils __attribute__((unused)),
		      int max_version __attribute__((unused)), int *out_version,
		      sasl_bearer_validator_plug_t **plug,
		      const char *plugname __attribute__((unused)))
{
    *out_version = 0;
    *plug = &t_validator;
    return SASL_OK;
}

static int t_no_validate_init(const sasl_utils_t *utils __attribute__((unused)),
			      int max_version __attribute__((unused)),
			      int *out_version,
			      sasl_bearer_validator_plug_t **plug,
			      const char *plugname __attribute__((unused)))
{
    *out_version = SASL_BEARER_VALIDATOR_PLUG_VERSION;
    *plug = &t_no_validate;
    return SASL_OK;
}

static int t_no_name_init(const sasl_utils_t *utils __attribute__((unused)),
			  int max_version __attribute__((unused)),
			  int *out_version,
			  sasl_bearer_validator_plug_t **plug,
			  const char *plugname __attribute__((unused)))
{
    *out_version = SASL_BEARER_VALIDATOR_PLUG_VERSION;
    *plug = &t_no_name;
    return SASL_OK;
}

static int t_validator_init(const sasl_utils_t *utils __attribute__((unused)),
			    int max_version, int *out_version,
			    sasl_bearer_validator_plug_t **plug,
			    const char *plugname __attribute__((unused)))
{
    if (max_version < SASL_BEARER_VALIDATOR_PLUG_VERSION) return SASL_BADVERS;
    *out_version = SASL_BEARER_VALIDATOR_PLUG_VERSION;
    *plug = &t_validator;
    return SASL_OK;
}

static int t_getpath(void *context __attribute__((unused)),
		     const char **path)
{
    *path = plugindir;
    return SASL_OK;
}

static int t_getopt(void *context __attribute__((unused)),
		    const char *plugin_name,
		    const char *option,
		    const char **result, unsigned *len)
{
    if (plugin_name && !strcmp(plugin_name, "tvalidator")
	&& !strcmp(option, "user")) {
	/* libtvalidator's own option */
	*result = "dave";
    } else if (!strcmp(option, "oauthbearer_openid_configuration")) {
	*result = "https://sso.example.org/.well-known/openid-configuration";
    } else if (!strcmp(option, "log_level")) {
	*result = "0";
    } else if (!strcmp(option, "bearer_validator") && validator_opt) {
	*result = validator_opt;
    } else {
	return SASL_FAIL;
    }
    if (len) *len = (unsigned) strlen(*result);
    return SASL_OK;
}

static const sasl_callback_t global_callbacks[] = {
    { SASL_CB_GETPATH, SASL_CB_PROC(&t_getpath), NULL },
    { SASL_CB_GETOPT, SASL_CB_PROC(&t_getopt), NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

static const sasl_callback_t server_callbacks[] = {
    { SASL_CB_SERVER_BEARER, SASL_CB_PROC(&t_oauthbearer), NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

static sasl_conn_t *new_server(int with_callback, unsigned flags,
			       sasl_ssf_t ext_ssf)
{
    sasl_conn_t *conn = NULL;
    sasl_security_properties_t secprops;

    if (sasl_server_new("imap", "server.example.org", NULL, NULL, NULL,
			with_callback ? server_callbacks : NULL,
			0, &conn) != SASL_OK) {
	printf("FAIL: sasl_server_new\n");
	exit(1);
    }
    memset(&secprops, 0, sizeof(secprops));
    secprops.maxbufsize = 65536;
    secprops.security_flags = flags;
    sasl_setprop(conn, SASL_SEC_PROPS, &secprops);
    if (ext_ssf) sasl_setprop(conn, SASL_SSF_EXTERNAL, &ext_ssf);
    return conn;
}

static int offered_mech(sasl_conn_t *conn, const char *mech)
{
    const char *list = NULL;
    char want[32];

    if (sasl_listmech(conn, NULL, " ", " ", " ", &list, NULL, NULL)
	!= SASL_OK || !list) {
	return 0;
    }
    snprintf(want, sizeof(want), " %s ", mech);
    return strstr(list, want) != NULL;
}

static int offered(sasl_conn_t *conn)
{
    return offered_mech(conn, "OAUTHBEARER");
}

/* Start a server exchange with a raw client message */
static int server_start_mech(sasl_conn_t *conn, const char *mech,
			     const char *msg, unsigned len,
			     const char **out, unsigned *outlen)
{
    memset(&seen, 0, sizeof(seen));
    return sasl_server_start(conn, mech, msg, len, out, outlen);
}

static int server_start(sasl_conn_t *conn, const char *msg, unsigned len,
			const char **out, unsigned *outlen)
{
    return server_start_mech(conn, "OAUTHBEARER", msg, len, out, outlen);
}

#define MSG(s) s, (unsigned) (sizeof(s) - 1)

static void test_offered(void)
{
    sasl_conn_t *conn;

    conn = new_server(0, 0, 0);
    CHECK("not offered without the callback", !offered(conn));
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    CHECK("offered with the callback", offered(conn));
    sasl_dispose(&conn);

    conn = new_server(1, SASL_SEC_NOPLAINTEXT, 0);
    CHECK("not offered for NOPLAINTEXT without TLS", !offered(conn));
    sasl_dispose(&conn);

    conn = new_server(1, SASL_SEC_NOPLAINTEXT, 256);
    CHECK("offered for NOPLAINTEXT with TLS", offered(conn));
    sasl_dispose(&conn);
}

static void test_server(void)
{
    sasl_conn_t *conn;
    const char *out, *user;
    unsigned outlen;
    int r;

    /* RFC 7628 section 4.1 */
    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,a=alice,\001host=server.example.org\001"
			       "port=143\001auth=Bearer good\001\001"),
		     &out, &outlen);
    CHECK("good token", r == SASL_OK);
    CHECK("request names OAUTHBEARER", !strcmp(seen.mech, "OAUTHBEARER"));
    CHECK("callback sees the authzid",
	  seen.have_authzid && !strcmp(seen.authzid, "alice"));
    CHECK("callback sees the token",
	  !strcmp(seen.token, "good") && seen.tokenlen == 4);
    CHECK("callback sees host and port",
	  !strcmp(seen.host, "server.example.org") && seen.port == 143);
    CHECK("callback sees no other pairs", seen.kvpairs[0] == '\0');
    user = NULL;
    sasl_getprop(conn, SASL_USERNAME, (const void **) &user);
    CHECK("user is alice", user && !strcmp(user, "alice"));
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer good\001\001"),
		     &out, &outlen);
    CHECK("no authzid", r == SASL_OK && !seen.have_authzid &&
	  !seen.host[0] && seen.port == 0);
    user = NULL;
    sasl_getprop(conn, SASL_USERNAME, (const void **) &user);
    CHECK("user comes from the token", user && !strcmp(user, "alice"));
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("y,,\001auth=bearer   good\001"
			       "foo=bar baz\001qux=\001\001"), &out, &outlen);
    CHECK("other pairs, lowercase scheme", r == SASL_OK &&
	  !strcmp(seen.kvpairs, "foo=bar baz;qux=;"));
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,a=bob,\001auth=Bearer good\001\001"),
		     &out, &outlen);
    CHECK("token for alice can't act as bob", r != SASL_OK);
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,a=a=2Cb=3Dc,\001auth=Bearer x\001\001"),
		     &out, &outlen);
    CHECK("authzid is decoded",
	  seen.have_authzid && !strcmp(seen.authzid, "a,b=c"));
    sasl_dispose(&conn);

    /* a b64token isn't base64: a JWT's "-", "_" and "." are fine */
    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer eyJ0.e-_~+/x.Q==\001\001"),
		     &out, &outlen);
    CHECK("b64token that isn't base64 reaches the callback",
	  r == SASL_CONTINUE && seen.called &&
	  !strcmp(seen.token, "eyJ0.e-_~+/x.Q=="));
    sasl_dispose(&conn);

    /* RFC 7628 section 4.3 */
    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer scoped\001\001"),
		     &out, &outlen);
    CHECK("bad token gets an error", r == SASL_CONTINUE);
    CHECK("error has status, scope and openid-configuration",
	  out && outlen == strlen(out) &&
	  !strcmp(out, "{\"status\":\"insufficient_scope\","
		  "\"scope\":\"mail \\\"read\\\"\","
		  "\"openid-configuration\":"
		  "\"https://sso.example.org/.well-known/openid-configuration\"}"));
    r = sasl_server_step(conn, MSG("\001"), &out, &outlen);
    CHECK("acknowledged error fails", r == SASL_BADAUTH);
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer bad\001\001"),
		     &out, &outlen);
    CHECK("status defaults to invalid_token", r == SASL_CONTINUE && out &&
	  !strncmp(out, "{\"status\":\"invalid_token\",", 26));
    r = sasl_server_step(conn, MSG("x"), &out, &outlen);
    CHECK("anything but kvsep after an error", r == SASL_BADPROT);
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer tryagain\001\001"),
		     &out, &outlen);
    CHECK("temporary failure", r == SASL_TRYAGAIN);
    sasl_dispose(&conn);
}

static void test_xoauth2(void)
{
    sasl_conn_t *conn;
    const char *out, *user;
    unsigned outlen;
    int r;

    conn = new_server(0, 0, 0);
    CHECK("xoauth2: not offered without the callback",
	  !offered_mech(conn, "XOAUTH2"));
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    CHECK("xoauth2: offered with the callback",
	  offered_mech(conn, "XOAUTH2"));
    r = server_start_mech(conn, "XOAUTH2",
			  MSG("user=alice\001auth=Bearer good\001\001"),
			  &out, &outlen);
    CHECK("xoauth2: good token", r == SASL_OK);
    CHECK("xoauth2: request names XOAUTH2", !strcmp(seen.mech, "XOAUTH2"));
    CHECK("xoauth2: user is passed as the authzid",
	  seen.have_authzid && !strcmp(seen.authzid, "alice") &&
	  !strcmp(seen.token, "good") && !seen.host[0] && seen.port == 0 &&
	  seen.kvpairs[0] == '\0');
    user = NULL;
    sasl_getprop(conn, SASL_USERNAME, (const void **) &user);
    CHECK("xoauth2: user is alice", user && !strcmp(user, "alice"));
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start_mech(conn, "XOAUTH2",
			  MSG("user=bob\001auth=Bearer good\001\001"),
			  &out, &outlen);
    CHECK("xoauth2: token for alice isn't bob's", r != SASL_OK);
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start_mech(conn, "XOAUTH2",
			  MSG("user=alice\001auth=Bearer scoped\001\001"),
			  &out, &outlen);
    CHECK("xoauth2: bad token gets an error", r == SASL_CONTINUE && out &&
	  !strcmp(out, "{\"status\":\"403\",\"schemes\":\"Bearer\","
		  "\"scope\":\"mail \\\"read\\\"\"}"));
    r = sasl_server_step(conn, "", 0, &out, &outlen);
    CHECK("xoauth2: empty response fails", r == SASL_BADAUTH);
    sasl_dispose(&conn);

    conn = new_server(1, 0, 0);
    r = server_start_mech(conn, "XOAUTH2",
			  MSG("user=alice\001auth=Bearer bad\001\001"),
			  &out, &outlen);
    CHECK("xoauth2: invalid token is 401", r == SASL_CONTINUE && out &&
	  !strcmp(out, "{\"status\":\"401\",\"schemes\":\"Bearer\"}"));
    r = sasl_server_step(conn, MSG("\001"), &out, &outlen);
    CHECK("xoauth2: kvsep isn't the acknowledgement", r == SASL_BADPROT);
    sasl_dispose(&conn);

    {
	static const struct {
	    const char *what;
	    const char *msg;
	} cases[] = {
	    { "GS2 header", "n,,\001auth=Bearer good\001\001" },
	    { "no user", "auth=Bearer good\001\001" },
	    { "empty user", "user=\001auth=Bearer good\001\001" },
	    { "no auth", "user=alice\001\001" },
	    { "other key", "user=alice\001host=x\001auth=Bearer good\001\001" },
	    { "bad token", "user=alice\001auth=Bearer go*d\001\001" },
	    { "\"=\" inside the token",
	      "user=alice\001auth=Bearer go=d\001\001" },
	    { "unterminated", "user=alice\001auth=Bearer good\001" },
	};
	unsigned i;

	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
	    char what[80];

	    conn = new_server(1, 0, 0);
	    r = server_start_mech(conn, "XOAUTH2", cases[i].msg,
				  (unsigned) strlen(cases[i].msg),
				  &out, &outlen);
	    snprintf(what, sizeof(what), "xoauth2: rejects %s", cases[i].what);
	    CHECK(what, r == SASL_BADPROT && !seen.called);
	    sasl_dispose(&conn);
	}
    }
}

static void test_malformed(void)
{
    static const struct {
	const char *what;
	const char *msg;
    } cases[] = {
	{ "channel binding", "p=tls-unique,,\001auth=Bearer good\001\001" },
	{ "no GS2 header", "\001auth=Bearer good\001\001" },
	{ "bad authzid encoding", "n,a=a=2Xb,\001auth=Bearer good\001\001" },
	{ "empty authzid", "n,a=,\001auth=Bearer good\001\001" },
	{ "no auth", "n,,\001host=x\001\001" },
	{ "not Bearer", "n,,\001auth=Basic good\001\001" },
	{ "empty token", "n,,\001auth=Bearer \001\001" },
	{ "bad token character", "n,,\001auth=Bearer go*d\001\001" },
	{ "\"=\" inside the token", "n,,\001auth=Bearer go=d\001\001" },
	{ "token of only \"=\"", "n,,\001auth=Bearer ==\001\001" },
	{ "repeated auth", "n,,\001auth=Bearer good\001auth=Bearer good\001\001" },
	{ "bad port", "n,,\001port=14x\001auth=Bearer good\001\001" },
	{ "big port", "n,,\001port=65536\001auth=Bearer good\001\001" },
	{ "bad key", "n,,\001a-b=c\001auth=Bearer good\001\001" },
	{ "unterminated", "n,,\001auth=Bearer good\001" },
	{ "data after the end", "n,,\001auth=Bearer good\001\001x" },
	{ "control character", "n,,\001x=\002\001auth=Bearer good\001\001" },
	{ "lone kvsep first", "\001" },
    };
    unsigned i;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
	sasl_conn_t *conn = new_server(1, 0, 0);
	const char *out;
	unsigned outlen;
	char what[80];
	int r;

	r = server_start(conn, cases[i].msg, (unsigned) strlen(cases[i].msg),
			 &out, &outlen);
	snprintf(what, sizeof(what), "rejects %s", cases[i].what);
	CHECK(what, r == SASL_BADPROT && !seen.called);
	sasl_dispose(&conn);
    }
}

static const char *client_token;

static int t_getsimple(void *context __attribute__((unused)), int id,
		       const char **result, unsigned *len)
{
    if (id != SASL_CB_AUTHNAME) return SASL_FAIL;
    *result = "alice";
    if (len) *len = 5;
    return SASL_OK;
}

static int t_getsecret(sasl_conn_t *conn __attribute__((unused)),
		       void *context __attribute__((unused)), int id,
		       sasl_secret_t **psecret)
{
    static union {
	sasl_secret_t s;
	char buf[sizeof(sasl_secret_t) + 64];
    } secret;

    const char *value;

    /* the password must never be sent as the token */
    if (id == SASL_CB_PASS) value = "password";
    else if (id == SASL_CB_BEARER_TOKEN) value = client_token;
    else return SASL_FAIL;
    secret.s.len = (unsigned long) strlen(value);
    memcpy(secret.s.data, value, secret.s.len + 1);
    *psecret = &secret.s;
    return SASL_OK;
}

/* An application that offers both a password and a token */
static const sasl_callback_t client_callbacks[] = {
    { SASL_CB_AUTHNAME, SASL_CB_PROC(&t_getsimple), NULL },
    { SASL_CB_PASS, SASL_CB_PROC(&t_getsecret), NULL },
    { SASL_CB_BEARER_TOKEN, SASL_CB_PROC(&t_getsecret), NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

/* Run a full exchange; returns the server's result */
static int exchange_mech(const char *mechname, const char *token,
			 int *client_result)
{
    sasl_conn_t *client = NULL, *server;
    const char *in = NULL, *out = NULL, *mech;
    unsigned inlen = 0, outlen = 0;
    int cr, sr;

    client_token = token;
    server = new_server(1, 0, 0);
    if (sasl_client_new("imap", "server.example.org", NULL,
			"192.0.2.1;143", client_callbacks, 0,
			&client) != SASL_OK) {
	printf("FAIL: sasl_client_new\n");
	exit(1);
    }

    cr = sasl_client_start(client, mechname, NULL, &out, &outlen, &mech);
    sr = SASL_BADPROT;
    if (cr == SASL_CONTINUE) {
	sr = sasl_server_start(server, mechname, out, outlen,
			       &in, &inlen);
	while (sr == SASL_CONTINUE) {
	    cr = sasl_client_step(client, in, inlen, NULL, &out, &outlen);
	    if (cr != SASL_CONTINUE && cr != SASL_OK) break;
	    sr = sasl_server_step(server, out, outlen, &in, &inlen);
	}
    }
    *client_result = cr;
    sasl_dispose(&client);
    sasl_dispose(&server);
    return sr;
}

static int exchange(const char *token, int *client_result)
{
    return exchange_mech("OAUTHBEARER", token, client_result);
}

static void test_client(void)
{
    int cr, sr;

    sr = exchange("good", &cr);
    CHECK("client: good token", sr == SASL_OK && cr == SASL_CONTINUE);
    CHECK("client: sends authzid, host and port",
	  !strcmp(seen.authzid, "alice") &&
	  !strcmp(seen.host, "server.example.org") && seen.port == 143);

    sr = exchange("bad", &cr);
    CHECK("client: bad token fails after the error",
	  sr == SASL_BADAUTH && cr == SASL_CONTINUE);

    seen.called = 0;
    sr = exchange("go=d", &cr);
    CHECK("client: rejects \"=\" inside the token",
	  cr == SASL_BADPARAM && !seen.called);

    sr = exchange_mech("XOAUTH2", "good", &cr);
    CHECK("xoauth2 client: good token", sr == SASL_OK &&
	  cr == SASL_CONTINUE && !strcmp(seen.authzid, "alice") &&
	  !seen.host[0]);

    sr = exchange_mech("XOAUTH2", "bad", &cr);
    CHECK("xoauth2 client: bad token fails after the error",
	  sr == SASL_BADAUTH && cr == SASL_CONTINUE);
}

/* Which callbacks make the client choose the mechanisms */
static void test_client_callbacks(void)
{
    static const sasl_callback_t pass_only[] = {
	{ SASL_CB_AUTHNAME, SASL_CB_PROC(&t_getsimple), NULL },
	{ SASL_CB_PASS, SASL_CB_PROC(&t_getsecret), NULL },
	{ SASL_CB_LIST_END, NULL, NULL }
    };
    static const sasl_callback_t interact[] = {
	{ SASL_CB_AUTHNAME, SASL_CB_PROC(&t_getsimple), NULL },
	{ SASL_CB_BEARER_TOKEN, NULL, NULL },
	{ SASL_CB_LIST_END, NULL, NULL }
    };
    sasl_conn_t *client, *server;
    sasl_interact_t *prompts = NULL;
    const char *out, *in, *mech;
    unsigned outlen, inlen;
    int r;

    if (sasl_client_new("imap", "server.example.org", NULL, NULL,
			pass_only, 0, &client) != SASL_OK) {
	printf("FAIL: sasl_client_new\n");
	exit(1);
    }
    r = sasl_client_start(client, "OAUTHBEARER XOAUTH2", NULL,
			  &out, &outlen, &mech);
    CHECK("client: a password alone doesn't choose the mechanisms",
	  r == SASL_NOMECH);
    sasl_dispose(&client);

    if (sasl_client_new("imap", "server.example.org", NULL, NULL,
			interact, 0, &client) != SASL_OK) {
	printf("FAIL: sasl_client_new\n");
	exit(1);
    }
    r = sasl_client_start(client, "OAUTHBEARER", &prompts,
			  &out, &outlen, &mech);
    CHECK("client: prompts for the token",
	  r == SASL_INTERACT && prompts &&
	  prompts[0].id == SASL_CB_BEARER_TOKEN &&
	  prompts[1].id == SASL_CB_LIST_END);
    if (r == SASL_INTERACT && prompts &&
	prompts[0].id == SASL_CB_BEARER_TOKEN) {
	prompts[0].result = "good";
	prompts[0].len = 4;
	r = sasl_client_start(client, "OAUTHBEARER", &prompts,
			      &out, &outlen, &mech);
	server = new_server(1, 0, 0);
	r = r == SASL_CONTINUE
	    ? server_start(server, out, outlen, &in, &inlen) : SASL_FAIL;
	CHECK("client: sends the prompted token",
	      r == SASL_OK && !strcmp(seen.token, "good"));
	sasl_dispose(&server);
    }
    sasl_dispose(&client);
}

static void test_validator(void)
{
    sasl_conn_t *conn;
    const char *out, *user;
    unsigned outlen;
    int r;

    r = sasl_bearer_validator_add_plugin("testval", &t_validator_init);
    CHECK("validator: added", r == SASL_OK);

    validator_opt = "nosuch";
    conn = new_server(0, 0, 0);
    CHECK("validator: not offered when the named one isn't loaded",
	  !offered(conn));
    sasl_dispose(&conn);

    validator_opt = "testval";
    conn = new_server(0, 0, 0);
    CHECK("validator: offered without the callback", offered(conn));
    r = server_start(conn, MSG("n,,\001auth=Bearer vgood\001\001"),
		     &out, &outlen);
    CHECK("validator: good token", r == SASL_OK && vseen.called);
    CHECK("validator: request names OAUTHBEARER",
	  !strcmp(vseen.mech, "OAUTHBEARER"));
    CHECK("validator: its strings were freed", vseen.freed);
    user = NULL;
    sasl_getprop(conn, SASL_USERNAME, (const void **) &user);
    CHECK("validator: user is carol", user && !strcmp(user, "carol"));
    sasl_dispose(&conn);

    conn = new_server(0, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer vscoped\001\001"),
		     &out, &outlen);
    CHECK("validator: rejected token gets the error with copied strings",
	  r == SASL_CONTINUE && vseen.freed && out &&
	  strstr(out, "\"status\":\"insufficient_scope\"") &&
	  strstr(out, "\"scope\":\"calendar\""));
    sasl_dispose(&conn);

    conn = new_server(0, 0, 0);
    CHECK("validator: XOAUTH2 offered", offered_mech(conn, "XOAUTH2"));
    r = server_start_mech(conn, "XOAUTH2",
			  MSG("user=carol\001auth=Bearer vgood\001\001"),
			  &out, &outlen);
    CHECK("validator: XOAUTH2 good token", r == SASL_OK);
    CHECK("validator: request names XOAUTH2", !strcmp(vseen.mech, "XOAUTH2"));
    sasl_dispose(&conn);

    /* the application's callback wins */
    conn = new_server(1, 0, 0);
    memset(&vseen, 0, sizeof(vseen));
    r = server_start(conn, MSG("n,,\001auth=Bearer good\001\001"),
		     &out, &outlen);
    CHECK("validator: the application's callback is used instead",
	  r == SASL_OK && seen.called && !vseen.called);
    sasl_dispose(&conn);

    conn = new_server(0, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer vtryagain\001\001"),
		     &out, &outlen);
    CHECK("validator: can't check now", r == SASL_TRYAGAIN && vseen.called);
    sasl_dispose(&conn);

    validator_opt = NULL;
}

/* Validators that sasl_bearer_validator_add_plugin() refuses */
static void test_validator_add(void)
{
    int r;

    r = sasl_bearer_validator_add_plugin("old", &t_old_init);
    CHECK("validator add: too old a version is refused", r == SASL_BADVERS);

    validator_freed = 0;
    r = sasl_bearer_validator_add_plugin("novalidate", &t_no_validate_init);
    CHECK("validator add: one without validate is refused",
	  r == SASL_BADPROT);
    CHECK("validator add: a refused one is freed", validator_freed);

    r = sasl_bearer_validator_add_plugin("noname", &t_no_name_init);
    CHECK("validator add: one without a name is refused", r == SASL_BADPROT);

    r = sasl_bearer_validator_add_plugin("null", NULL);
    CHECK("validator add: no init function is refused", r == SASL_BADPARAM);
    validator_freed = 0;
}

/* libtvalidator, loaded from disk as an installed validator is */
static void test_validator_module(void)
{
    sasl_conn_t *conn;
    const char *out, *user;
    unsigned outlen;
    int r;

    validator_opt = "tvalidator";
    conn = new_server(0, 0, 0);
    CHECK("validator module: loaded and offered", offered(conn));
    r = server_start(conn, MSG("n,,\001auth=Bearer mod-good\001\001"),
		     &out, &outlen);
    CHECK("validator module: good token", r == SASL_OK);
    user = NULL;
    sasl_getprop(conn, SASL_USERNAME, (const void **) &user);
    CHECK("validator module: user comes from its own option",
	  user && !strcmp(user, "dave"));
    sasl_dispose(&conn);

    conn = new_server(0, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer mod-bad\001\001"),
		     &out, &outlen);
    CHECK("validator module: bad token gets the invalid_token error",
	  r == SASL_CONTINUE && out &&
	  strstr(out, "\"status\":\"invalid_token\""));
    sasl_dispose(&conn);

    conn = new_server(0, 0, 0);
    r = server_start(conn, MSG("n,,\001auth=Bearer mod-tryagain\001\001"),
		     &out, &outlen);
    CHECK("validator module: can't check now", r == SASL_TRYAGAIN);
    sasl_dispose(&conn);

    validator_opt = NULL;
}

/* A password callback whose password is a token, as when a person
   gives a token where an application asks for a password */
static int t_pass_is_token(sasl_conn_t *conn __attribute__((unused)),
			   void *context __attribute__((unused)), int id,
			   sasl_secret_t **psecret)
{
    static union {
	sasl_secret_t s;
	char buf[sizeof(sasl_secret_t) + 64];
    } secret;

    if (id != SASL_CB_PASS) return SASL_FAIL;
    secret.s.len = (unsigned long) strlen(client_token);
    memcpy(secret.s.data, client_token, secret.s.len + 1);
    *psecret = &secret.s;
    return SASL_OK;
}

/* Start the client with mechlist and hand its first message to a server;
   returns the server's result, or SASL_FAIL if the client didn't start */
static int start_both(const sasl_callback_t *cbs, const char *mechlist,
		      const char **chosen)
{
    sasl_conn_t *client, *server;
    sasl_interact_t *prompts = NULL;
    const char *out = NULL, *in, *mech = NULL;
    unsigned outlen = 0, inlen;
    int r;

    if (sasl_client_new("imap", "server.example.org", NULL, NULL,
			cbs, 0, &client) != SASL_OK) {
	printf("FAIL: sasl_client_new\n");
	exit(1);
    }
    r = sasl_client_start(client, mechlist, &prompts, &out, &outlen, &mech);
    if (r == SASL_INTERACT && prompts) {
	/* answer as an application that only knows passwords does */
	sasl_interact_t *p;

	for (p = prompts; p->id != SASL_CB_LIST_END; p++) {
	    if (p->id != SASL_CB_PASS) {
		r = SASL_FAIL;
		break;
	    }
	    p->result = client_token;
	    p->len = (unsigned) strlen(client_token);
	}
	if (r == SASL_INTERACT) {
	    r = sasl_client_start(client, mechlist, &prompts,
				  &out, &outlen, &mech);
	}
    }
    if (chosen) *chosen = (r == SASL_CONTINUE && mech) ? mech : NULL;
    if (r != SASL_CONTINUE) {
	sasl_dispose(&client);
	return SASL_FAIL;
    }
    memset(&seen, 0, sizeof(seen));
    server = new_server(1, 0, 0);
    r = sasl_server_start(server, mech, out, outlen, &in, &inlen);
    sasl_dispose(&server);
    sasl_dispose(&client);
    return r;
}

/* A client plugin that records the explicit_mech the library gives it */
static int seen_explicit = -1;

static int t_explicit_new(void *glob_context __attribute__((unused)),
			  sasl_client_params_t *cparams,
			  void **conn_context)
{
    seen_explicit = cparams->explicit_mech;
    *conn_context = NULL;
    return SASL_OK;
}

static int t_explicit_step(void *conn_context __attribute__((unused)),
			   sasl_client_params_t *cparams __attribute__((unused)),
			   const char *serverin __attribute__((unused)),
			   unsigned serverinlen __attribute__((unused)),
			   sasl_interact_t **prompt_need __attribute__((unused)),
			   const char **clientout,
			   unsigned *clientoutlen,
			   sasl_out_params_t *oparams __attribute__((unused)))
{
    *clientout = "";
    *clientoutlen = 0;
    return SASL_CONTINUE;
}

static const unsigned long t_explicit_prompts[] = { SASL_CB_LIST_END };

static sasl_client_plug_t t_explicit_plug[] = {
    {
	"T-EXPLICIT", 0, 0, SASL_FEAT_WANT_CLIENT_FIRST, t_explicit_prompts,
	NULL, &t_explicit_new, &t_explicit_step, NULL, NULL, NULL, NULL, NULL
    }
};

static int t_explicit_init(const sasl_utils_t *utils __attribute__((unused)),
			   int max_version, int *out_version,
			   sasl_client_plug_t **pluglist, int *plugcount)
{
    if (max_version < SASL_CLIENT_PLUG_VERSION) return SASL_BADVERS;
    *out_version = SASL_CLIENT_PLUG_VERSION;
    *pluglist = t_explicit_plug;
    *plugcount = 1;
    return SASL_OK;
}

/* What explicit_mech a plugin sees when started with mechlist */
static int explicit_for(const char *mechlist)
{
    sasl_conn_t *client;
    const char *out, *mech;
    unsigned outlen;
    int r;

    seen_explicit = -1;
    if (sasl_client_new("imap", "server.example.org", NULL, NULL,
			NULL, 0, &client) != SASL_OK) {
	printf("FAIL: sasl_client_new\n");
	exit(1);
    }
    r = sasl_client_start(client, mechlist, NULL, &out, &outlen, &mech);
    sasl_dispose(&client);
    return r == SASL_CONTINUE ? seen_explicit : -2;
}

static void test_explicit_param(void)
{
    int r;

    r = sasl_client_add_plugin("texplicit", &t_explicit_init);
    CHECK("explicit_mech: plugin added", r == SASL_OK);
    CHECK("explicit_mech: 1 when the mechanism is named alone",
	  explicit_for("T-EXPLICIT") == 1);
    CHECK("explicit_mech: 0 when it's chosen from a list",
	  explicit_for("T-EXPLICIT T-NONESUCH") == 0);
}

/* An application that names the mechanism alone, but only knows
   passwords: the password is the token */
static void test_client_explicit(void)
{
    static const sasl_callback_t pass_only[] = {
	{ SASL_CB_AUTHNAME, SASL_CB_PROC(&t_getsimple), NULL },
	{ SASL_CB_PASS, SASL_CB_PROC(&t_pass_is_token), NULL },
	{ SASL_CB_LIST_END, NULL, NULL }
    };
    /* as OpenLDAP's clients: the password is prompted for */
    static const sasl_callback_t pass_prompted[] = {
	{ SASL_CB_AUTHNAME, SASL_CB_PROC(&t_getsimple), NULL },
	{ SASL_CB_PASS, NULL, NULL },
	{ SASL_CB_LIST_END, NULL, NULL }
    };
    const char *chosen;
    int r;

    client_token = "good";

    r = start_both(pass_only, "OAUTHBEARER", NULL);
    CHECK("explicit: the password is sent as the token",
	  r == SASL_OK && !strcmp(seen.token, "good"));

    r = start_both(pass_only, "XOAUTH2", NULL);
    CHECK("explicit: XOAUTH2 too", r == SASL_OK && !strcmp(seen.token, "good"));

    r = start_both(pass_prompted, "OAUTHBEARER", NULL);
    CHECK("explicit: the password prompt answers for the token",
	  r == SASL_OK && !strcmp(seen.token, "good"));

    r = start_both(pass_only, "OAUTHBEARER XOAUTH2", &chosen);
    CHECK("explicit: not when choosing from a list", r == SASL_FAIL);

    r = start_both(pass_only, " OAUTHBEARER ", NULL);
    CHECK("explicit: white space around the name is still one name",
	  r == SASL_OK);

    /* an application that has a token callback gives the token */
    client_token = "good";
    r = start_both(client_callbacks, "OAUTHBEARER", NULL);
    CHECK("explicit: the token callback is used when there is one",
	  r == SASL_OK && !strcmp(seen.token, "good"));
}

int main(void)
{
    int r;

    plugindir = getenv("T_PLUGINDIR");
    if (!plugindir || !*plugindir) plugindir = T_BUILD_PLUGINDIR;
    /* and the tests' own validator plugin */
    snprintf(pluginpath, sizeof(pluginpath), "%s%c%s", plugindir,
#ifdef _WIN32
	     ';',
#else
	     ':',
#endif
	     T_BUILD_TESTPLUGINDIR);
    plugindir = pluginpath;

    r = sasl_server_init(global_callbacks, "t_oauthbearer");
    if (r != SASL_OK) {
	printf("FAIL: sasl_server_init: %d\n", r);
	return 1;
    }
    r = sasl_client_init(global_callbacks);
    if (r != SASL_OK) {
	printf("FAIL: sasl_client_init: %d\n", r);
	return 1;
    }

    test_offered();
    test_validator_add();
    test_validator();
    test_validator_module();
    test_server();
    test_malformed();
    test_xoauth2();
    test_client();
    test_client_callbacks();
    test_client_explicit();
    test_explicit_param();

    sasl_client_done();
    sasl_server_done();
    CHECK("validator: validator_free is called at sasl_server_done",
	  validator_freed);
    return failures ? 1 : 0;
}
