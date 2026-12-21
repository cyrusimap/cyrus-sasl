/* OAUTHBEARER SASL plugin (RFC 7628)
 * Ken Murchison
 */
/*
 * Copyright (c) 2026 Carnegie Mellon University.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * 3. The name "Carnegie Mellon University" must not be used to
 *    endorse or promote products derived from this software without
 *    prior written permission. For permission or any other legal
 *    details, please contact
 *      Carnegie Mellon University
 *      Center for Technology Transfer and Enterprise Creation
 *      4615 Forbes Avenue
 *      Suite 302
 *      Pittsburgh, PA  15213
 *      (412) 268-7393, fax: (412) 268-7395
 *      innovation@andrew.cmu.edu
 *
 * 4. Redistributions of any form whatsoever must retain the following
 *    acknowledgment:
 *    "This product includes software developed by Computing Services
 *     at Carnegie Mellon University (http://www.cmu.edu/computing/)."
 *
 * CARNEGIE MELLON UNIVERSITY DISCLAIMS ALL WARRANTIES WITH REGARD TO
 * THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS, IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
 * FOR ANY SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/* The server hands the token to the application's
 * SASL_CB_SERVER_BEARER callback, and doesn't offer the mechanisms
 * without one.  The client sends the token it gets from
 * SASL_CB_BEARER_TOKEN, and isn't chosen without one, unless the
 * application named the mechanism alone: then the password stands in.
 *
 * XOAUTH2 is Google's older form of OAUTHBEARER, which Gmail and
 * Microsoft 365 also accept: "user=" name ^A "auth=Bearer " token ^A ^A,
 * with no GS2 header, host or port, an HTTP status code in the error,
 * and an empty response to it.  The server passes the user name to the
 * callback as the authzid.  It's defined by
 * https://developers.google.com/gmail/imap/xoauth2-protocol
 */

#include <config.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sasl.h>
#include <saslplug.h>

#include "plugin_common.h"

#ifdef macintosh
#include <sasl_oauthbearer_plugin_decl.h>
#endif

/*****************************  Common Section  *****************************/

#define KVSEP '\001'

/* Which mechanism a connection runs, passed as the glob_context */
typedef struct mech {
    const char *name;
    bool xoauth2;
} mech_t;

static const mech_t oauthbearer_mech = { "OAUTHBEARER", false };
static const mech_t xoauth2_mech = { "XOAUTH2", true };

/* Is c allowed in a key (RFC 7628 section 3.1: 1*(ALPHA))? */
static int is_key_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

/* Is c allowed in a value (VCHAR / SP / HTAB / CR / LF)? */
static int is_value_char(unsigned char c)
{
    return (c >= 0x21 && c <= 0x7e) || c == ' ' || c == '\t' ||
	c == '\r' || c == '\n';
}

/* Is c allowed in a b64token (RFC 6750 section 2.1)? */
static int is_b64token_char(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
	(c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' ||
	c == '~' || c == '+' || c == '/';
}

/*
 * Is s[0..len) a b64token: 1*b64token-char *"="?  The token is opaque,
 * not base64: it isn't decoded, and has no length or padding rule.
 */
static int is_b64token(const char *s, size_t len)
{
    size_t i = 0;

    while (i < len && is_b64token_char((unsigned char) s[i])) i++;
    if (i == 0) return 0;
    while (i < len && s[i] == '=') i++;
    return i == len;
}

static int append_raw(const sasl_utils_t *utils, char **buf,
		      unsigned *buflen, unsigned *len, const char *s)
{
    unsigned addlen = (unsigned) strlen(s);
    int r;

    r = _plug_buf_alloc(utils, buf, buflen, *len + addlen + 1);
    if (r != SASL_OK) return r;
    memcpy(*buf + *len, s, addlen + 1);
    *len += addlen;
    return SASL_OK;
}

/*****************************  Server Section  *****************************/

typedef struct server_context {
    const mech_t *mech;
    int state;			/* 0: start, 1: sent an error */
    char *msg;			/* copy of the client's message, split up */
    unsigned msglen;
    sasl_bearer_kvpair_t *kvpairs;
    char *out_buf;
    unsigned out_buf_len;
} server_context_t;

/* Decode a GS2 saslname in place: "=2C" is ',' and "=3D" is '='. */
static int decode_saslname(char *s)
{
    char *in = s, *out = s;

    while (*in) {
	if (*in == '=') {
	    if (in[1] == '2' && in[2] == 'C') *out++ = ',';
	    else if (in[1] == '3' && in[2] == 'D') *out++ = '=';
	    else return SASL_BADPROT;
	    in += 3;
	} else {
	    *out++ = *in++;
	}
    }
    *out = '\0';
    return SASL_OK;
}

/* Parse the client's message into req.  The strings point into
 * text->msg, a NUL-terminated copy that is split up in place. */
static int parse_client_message(server_context_t *text,
				const sasl_utils_t *utils,
				const char *clientin, unsigned clientinlen,
				sasl_bearer_request_t *req)
{
    char *p, *end, *authzid = NULL, *auth = NULL, *host = NULL, *port = NULL;
    unsigned npairs = 0, nother = 0, i;

    if (clientinlen == 0 || memchr(clientin, '\0', clientinlen)) {
	SETERROR(utils, "OAUTHBEARER message is empty or contains a NUL");
	return SASL_BADPROT;
    }
    text->msg = utils->malloc(clientinlen + 1);
    if (!text->msg) {
	MEMERROR(utils);
	return SASL_NOMEM;
    }
    text->msglen = clientinlen;
    memcpy(text->msg, clientin, clientinlen);
    text->msg[clientinlen] = '\0';
    p = text->msg;
    end = p + clientinlen;

    /* gs2-header: gs2-cb-flag "," [authzid] ","
     * There's no channel binding, so the flag is "n" or "y". */
    if ((p[0] != 'n' && p[0] != 'y') || p[1] != ',') {
	SETERROR(utils, "OAUTHBEARER message has a bad GS2 header");
	return SASL_BADPROT;
    }
    p += 2;
    if (p[0] == 'a' && p[1] == '=') {
	authzid = p + 2;
	p = strchr(authzid, ',');
	if (!p || p == authzid ||
	    memchr(authzid, KVSEP, (size_t) (p - authzid))) {
	    SETERROR(utils, "OAUTHBEARER message has a bad authzid");
	    return SASL_BADPROT;
	}
	*p = '\0';
	if (decode_saslname(authzid) != SASL_OK) {
	    SETERROR(utils, "OAUTHBEARER authzid is badly encoded");
	    return SASL_BADPROT;
	}
    } else if (p[0] != ',') {
	SETERROR(utils, "OAUTHBEARER message has a bad GS2 header");
	return SASL_BADPROT;
    }
    p++;

    /* kvsep *kvpair kvsep, where kvpair is key "=" value kvsep */
    if (p >= end || *p != KVSEP) {
	SETERROR(utils, "OAUTHBEARER message is missing a separator");
	return SASL_BADPROT;
    }
    *p++ = '\0';

    /* Count the pairs, so the array can be allocated at once */
    for (i = 0; p + i < end; i++) {
	if (p[i] == KVSEP) npairs++;
    }
    if (npairs == 0 || end[-1] != KVSEP) {
	SETERROR(utils, "OAUTHBEARER message isn't terminated");
	return SASL_BADPROT;
    }
    npairs--;		/* the final kvsep ends the list */
    text->kvpairs = utils->malloc((npairs + 1) * sizeof(*text->kvpairs));
    if (!text->kvpairs) {
	MEMERROR(utils);
	return SASL_NOMEM;
    }

    for (i = 0; i < npairs; i++) {
	char *key = p, *value, *sep;

	while (is_key_char((unsigned char) *p)) p++;
	if (p == key || *p != '=') {
	    SETERROR(utils, "OAUTHBEARER message has a bad key");
	    return SASL_BADPROT;
	}
	*p++ = '\0';
	value = p;
	sep = strchr(value, KVSEP);
	for (; p < sep; p++) {
	    if (!is_value_char((unsigned char) *p)) {
		SETERROR(utils, "OAUTHBEARER message has a bad value");
		return SASL_BADPROT;
	    }
	}
	*p++ = '\0';

	if (!strcmp(key, "auth")) {
	    if (auth) goto duplicate;
	    auth = value;
	} else if (!strcmp(key, "host")) {
	    if (host) goto duplicate;
	    host = value;
	} else if (!strcmp(key, "port")) {
	    if (port) goto duplicate;
	    port = value;
	} else {
	    text->kvpairs[nother].key = key;
	    text->kvpairs[nother].value = value;
	    nother++;
	}
    }
    if (p != end - 1) {
	SETERROR(utils, "OAUTHBEARER message has data after its end");
	return SASL_BADPROT;
    }
    text->kvpairs[nother].key = NULL;
    text->kvpairs[nother].value = NULL;
    req->kvpairs = text->kvpairs;

    /* auth = "Bearer" 1*SP b64token, the scheme case-insensitive */
    if (!auth || strncasecmp(auth, "Bearer ", 7) != 0) {
	SETERROR(utils, "OAUTHBEARER message has no bearer token");
	return SASL_BADPROT;
    }
    auth += 7;
    while (*auth == ' ') auth++;
    if (!is_b64token(auth, strlen(auth))) {
	SETERROR(utils, "OAUTHBEARER bearer token is malformed");
	return SASL_BADPROT;
    }

    if (port) {
	unsigned long n = 0;

	for (p = port; *p >= '0' && *p <= '9' && n <= 65535; p++) {
	    n = n * 10 + (*p - '0');
	}
	if (p == port || *p != '\0' || n > 65535) {
	    SETERROR(utils, "OAUTHBEARER message has a bad port");
	    return SASL_BADPROT;
	}
	req->port = (unsigned) n;
    }

    req->authzid = authzid;
    req->token = auth;
    req->tokenlen = (unsigned) strlen(auth);
    req->host = host;
    return SASL_OK;

  duplicate:
    SETERROR(utils, "OAUTHBEARER message repeats a key");
    return SASL_BADPROT;
}

/* Append s to buf as a JSON string */
static int append_json_string(const sasl_utils_t *utils, char **buf,
			      unsigned *buflen, unsigned *len, const char *s)
{
    int r;

    for (; ; s++) {
	char esc[7];
	const char *add = esc;
	unsigned addlen;
	unsigned char c = (unsigned char) *s;

	if (c == '\0') {
	    break;
	} else if (c == '"' || c == '\\') {
	    esc[0] = '\\';
	    esc[1] = (char) c;
	    addlen = 2;
	} else if (c < 0x20) {
	    snprintf(esc, sizeof(esc), "\\u%04x", c);
	    addlen = 6;
	} else {
	    add = (const char *) s;
	    addlen = 1;
	}
	r = _plug_buf_alloc(utils, buf, buflen, *len + addlen + 1);
	if (r != SASL_OK) return r;
	memcpy(*buf + *len, add, addlen);
	*len += addlen;
    }
    (*buf)[*len] = '\0';
    return SASL_OK;
}

/* Build the RFC 7628 section 3.2.2 error challenge */
static int make_error(server_context_t *text, sasl_server_params_t *params,
		      const sasl_bearer_result_t *res, unsigned *outlen)
{
    const sasl_utils_t *utils = params->utils;
    const char *status = res->status ? res->status : "invalid_token";
    const char *config = NULL;
    unsigned len = 0;
    int r;

    utils->getopt(utils->getopt_context, "OAUTHBEARER",
		  "oauthbearer_openid_configuration", &config, NULL);

    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		   "{\"status\":\"");
    if (r == SASL_OK)
	r = append_json_string(utils, &text->out_buf, &text->out_buf_len,
			       &len, status);
    if (r == SASL_OK && res->scope) {
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "\",\"scope\":\"");
	if (r == SASL_OK)
	    r = append_json_string(utils, &text->out_buf, &text->out_buf_len,
				   &len, res->scope);
    }
    if (r == SASL_OK && config && *config) {
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "\",\"openid-configuration\":\"");
	if (r == SASL_OK)
	    r = append_json_string(utils, &text->out_buf, &text->out_buf_len,
				   &len, config);
    }
    if (r == SASL_OK)
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len, "\"}");
    *outlen = len;
    return r;
}

/* Parse an XOAUTH2 message: "user=" name ^A "auth=Bearer " token ^A ^A.
 * The user name becomes req->authzid. */
static int parse_xoauth2_message(server_context_t *text,
				 const sasl_utils_t *utils,
				 const char *clientin, unsigned clientinlen,
				 sasl_bearer_request_t *req)
{
    char *p, *user, *auth;

    if (clientinlen == 0 || memchr(clientin, '\0', clientinlen)) {
	SETERROR(utils, "XOAUTH2 message is empty or contains a NUL");
	return SASL_BADPROT;
    }
    text->msg = utils->malloc(clientinlen + 1);
    text->kvpairs = utils->malloc(sizeof(*text->kvpairs));
    if (!text->msg || !text->kvpairs) {
	MEMERROR(utils);
	return SASL_NOMEM;
    }
    text->msglen = clientinlen;
    memcpy(text->msg, clientin, clientinlen);
    text->msg[clientinlen] = '\0';
    text->kvpairs[0].key = NULL;
    text->kvpairs[0].value = NULL;

    if (clientinlen < 2 || strncmp(text->msg, "user=", 5) != 0 ||
	text->msg[clientinlen - 1] != KVSEP ||
	text->msg[clientinlen - 2] != KVSEP) {
	SETERROR(utils, "XOAUTH2 message is malformed");
	return SASL_BADPROT;
    }
    text->msg[clientinlen - 2] = '\0';

    user = text->msg + 5;
    p = strchr(user, KVSEP);
    if (!p || p == user) {
	SETERROR(utils, "XOAUTH2 message has no user");
	return SASL_BADPROT;
    }
    *p++ = '\0';
    for (auth = user; auth < p - 1; auth++) {
	if (!is_value_char((unsigned char) *auth)) {
	    SETERROR(utils, "XOAUTH2 user is malformed");
	    return SASL_BADPROT;
	}
    }

    /* "auth=Bearer " b64token, and nothing after it */
    if (strncmp(p, "auth=", 5) != 0 || strncasecmp(p + 5, "Bearer ", 7) != 0) {
	SETERROR(utils, "XOAUTH2 message has no bearer token");
	return SASL_BADPROT;
    }
    auth = p + 12;
    while (*auth == ' ') auth++;
    if (!is_b64token(auth, strlen(auth))) {
	SETERROR(utils, "XOAUTH2 bearer token is malformed");
	return SASL_BADPROT;
    }

    req->authzid = user;
    req->token = auth;
    req->tokenlen = (unsigned) strlen(auth);
    req->kvpairs = text->kvpairs;
    return SASL_OK;
}

/* Build the XOAUTH2 error challenge, with the HTTP status code that
 * RFC 6750 section 3.1 gives the error */
static int make_xoauth2_error(server_context_t *text,
			      sasl_server_params_t *params,
			      const sasl_bearer_result_t *res,
			      unsigned *outlen)
{
    const sasl_utils_t *utils = params->utils;
    const char *code = "401";
    unsigned len = 0;
    int r;

    if (res->status && !strcmp(res->status, "invalid_request")) {
	code = "400";
    } else if (res->status && !strcmp(res->status, "insufficient_scope")) {
	code = "403";
    }

    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		   "{\"status\":\"");
    if (r == SASL_OK)
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len, code);
    if (r == SASL_OK)
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "\",\"schemes\":\"Bearer");
    if (r == SASL_OK && res->scope) {
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "\",\"scope\":\"");
	if (r == SASL_OK)
	    r = append_json_string(utils, &text->out_buf, &text->out_buf_len,
				   &len, res->scope);
    }
    if (r == SASL_OK)
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len, "\"}");
    *outlen = len;
    return r;
}

static int oauthbearer_server_mech_new(void *glob_context,
				       sasl_server_params_t *sparams,
				       const char *challenge __attribute__((unused)),
				       unsigned challen __attribute__((unused)),
				       void **conn_context)
{
    server_context_t *text;

    text = sparams->utils->malloc(sizeof(server_context_t));
    if (!text) {
	MEMERROR(sparams->utils);
	return SASL_NOMEM;
    }
    memset(text, 0, sizeof(server_context_t));
    text->mech = (const mech_t *) glob_context;
    *conn_context = text;
    return SASL_OK;
}

static int oauthbearer_server_mech_step(void *conn_context,
					sasl_server_params_t *params,
					const char *clientin,
					unsigned clientinlen,
					const char **serverout,
					unsigned *serveroutlen,
					sasl_out_params_t *oparams)
{
    server_context_t *text = (server_context_t *) conn_context;
    const sasl_utils_t *utils = params->utils;
    sasl_server_bearer_t *cb = NULL;
    void *cb_context;
    sasl_bearer_request_t req;
    sasl_bearer_result_t res;
    unsigned flags;
    int r;

    *serverout = NULL;
    *serveroutlen = 0;

    if (text->state == 1) {
	/* RFC 7628 section 3.2.2: after an error, the client sends a
	   lone kvsep (XOAUTH2: an empty response), and the server fails
	   the exchange. */
	if (text->mech->xoauth2 ? clientinlen != 0
	    : (clientinlen != 1 || clientin[0] != KVSEP)) {
	    utils->seterror(utils->conn, 0,
			    "%s client didn't acknowledge the error",
			    text->mech->name);
	    return SASL_BADPROT;
	}
	utils->seterror(utils->conn, 0, "%s token was not accepted",
			text->mech->name);
	return SASL_BADAUTH;
    }

    if (utils->getcallback(utils->conn, SASL_CB_SERVER_BEARER,
			   (sasl_callback_ft *) &cb, &cb_context) != SASL_OK
	|| !cb) {
	utils->seterror(utils->conn, 0,
			"%s needs a SASL_CB_SERVER_BEARER callback",
			text->mech->name);
	return SASL_NOMECH;
    }

    memset(&req, 0, sizeof(req));
    req.size = sizeof(req);
    req.mech = text->mech->name;
    if (text->mech->xoauth2) {
	r = parse_xoauth2_message(text, utils, clientin, clientinlen, &req);
    } else {
	r = parse_client_message(text, utils, clientin, clientinlen, &req);
    }
    if (r != SASL_OK) return r;

    memset(&res, 0, sizeof(res));
    res.size = sizeof(res);
    r = cb(utils->conn, cb_context, &req, &res);

    if (r == SASL_BADAUTH) {
	if (text->mech->xoauth2) {
	    r = make_xoauth2_error(text, params, &res, serveroutlen);
	} else {
	    r = make_error(text, params, &res, serveroutlen);
	}
	if (r != SASL_OK) return r;
	*serverout = text->out_buf;
	text->state = 1;
	return SASL_CONTINUE;
    }
    if (r != SASL_OK) {
	if (r == SASL_TRYAGAIN || r == SASL_UNAVAIL) {
	    utils->seterror(utils->conn, 0,
			    "%s token can't be checked right now",
			    text->mech->name);
	}
	return r;
    }
    if (!res.user || !*res.user) {
	utils->seterror(utils->conn, 0,
			"%s callback accepted a token for no user",
			text->mech->name);
	return SASL_FAIL;
    }

    /* The token says who the user is; the authzid, if any, is who they
       want to act as, subject to the proxy policy. */
    flags = SASL_CU_AUTHID | SASL_CU_EXTERNALLY_VERIFIED;
    if (!req.authzid || !strcmp(req.authzid, res.user)) {
	flags |= SASL_CU_AUTHZID;
    }
    r = params->canon_user(utils->conn, res.user, 0, flags, oparams);
    if (r != SASL_OK) return r;
    if (!(flags & SASL_CU_AUTHZID)) {
	r = params->canon_user(utils->conn, req.authzid, 0,
			       SASL_CU_AUTHZID, oparams);
	if (r != SASL_OK) return r;
    }

    oparams->doneflag = 1;
    oparams->mech_ssf = 0;
    oparams->maxoutbuf = 0;
    oparams->encode_context = NULL;
    oparams->encode = NULL;
    oparams->decode_context = NULL;
    oparams->decode = NULL;
    oparams->param_version = 0;

    return SASL_OK;
}

static void oauthbearer_server_mech_dispose(void *conn_context,
					    const sasl_utils_t *utils)
{
    server_context_t *text = (server_context_t *) conn_context;

    if (!text) return;
    if (text->msg) {
	/* it holds the token */
	memset(text->msg, 0, text->msglen);
	utils->free(text->msg);
    }
    if (text->kvpairs) utils->free(text->kvpairs);
    if (text->out_buf) utils->free(text->out_buf);
    utils->free(text);
}

static int oauthbearer_server_mech_avail(void *glob_context __attribute__((unused)),
					 sasl_server_params_t *sparams,
					 void **conn_context __attribute__((unused)))
{
    sasl_server_bearer_t *cb = NULL;
    void *cb_context;

    if (sparams->utils->getcallback(sparams->utils->conn,
				    SASL_CB_SERVER_BEARER,
				    (sasl_callback_ft *) &cb,
				    &cb_context) != SASL_OK || !cb) {
	return SASL_NOMECH;
    }
    return SASL_OK;
}

static sasl_server_plug_t oauthbearer_server_plugins[] =
{
    {
	"OAUTHBEARER",			/* mech_name */
	0,				/* max_ssf */
	SASL_SEC_NOANONYMOUS
	| SASL_SEC_PASS_CREDENTIALS,	/* security_flags */
	SASL_FEAT_WANT_CLIENT_FIRST
	| SASL_FEAT_ALLOWS_PROXY,	/* features */
	(void *) &oauthbearer_mech,	/* glob_context */
	&oauthbearer_server_mech_new,	/* mech_new */
	&oauthbearer_server_mech_step,	/* mech_step */
	&oauthbearer_server_mech_dispose, /* mech_dispose */
	NULL,				/* mech_free */
	NULL,				/* setpass */
	NULL,				/* user_query */
	NULL,				/* idle */
	&oauthbearer_server_mech_avail,	/* mech_avail */
	NULL				/* spare */
    },
    {
	"XOAUTH2",			/* mech_name */
	0,				/* max_ssf */
	SASL_SEC_NOANONYMOUS
	| SASL_SEC_PASS_CREDENTIALS,	/* security_flags */
	SASL_FEAT_WANT_CLIENT_FIRST,	/* features */
	(void *) &xoauth2_mech,		/* glob_context */
	&oauthbearer_server_mech_new,	/* mech_new */
	&oauthbearer_server_mech_step,	/* mech_step */
	&oauthbearer_server_mech_dispose, /* mech_dispose */
	NULL,				/* mech_free */
	NULL,				/* setpass */
	NULL,				/* user_query */
	NULL,				/* idle */
	&oauthbearer_server_mech_avail,	/* mech_avail */
	NULL				/* spare */
    }
};

int oauthbearer_server_plug_init(const sasl_utils_t *utils,
				 int maxversion,
				 int *out_version,
				 sasl_server_plug_t **pluglist,
				 int *plugcount)
{
    if (maxversion < SASL_SERVER_PLUG_VERSION) {
	SETERROR(utils, "OAUTHBEARER version mismatch");
	return SASL_BADVERS;
    }

    *out_version = SASL_SERVER_PLUG_VERSION;
    *pluglist = oauthbearer_server_plugins;
    *plugcount = 2;

    return SASL_OK;
}

/*****************************  Client Section  *****************************/

typedef struct client_context {
    const mech_t *mech;
    int state;		/* 0: start, 1: sent the token, 2: acknowledged an error */
    char *out_buf;
    unsigned out_buf_len;
} client_context_t;

/* Append s to buf as a GS2 saslname: ',' is "=2C" and '=' is "=3D" */
static int append_saslname(const sasl_utils_t *utils, char **buf,
			   unsigned *buflen, unsigned *len, const char *s)
{
    int r;

    for (; *s; s++) {
	const char *add = s;
	unsigned addlen = 1;

	if (*s == ',') {
	    add = "=2C";
	    addlen = 3;
	} else if (*s == '=') {
	    add = "=3D";
	    addlen = 3;
	}
	r = _plug_buf_alloc(utils, buf, buflen, *len + addlen + 1);
	if (r != SASL_OK) return r;
	memcpy(*buf + *len, add, addlen);
	*len += addlen;
    }
    (*buf)[*len] = '\0';
    return SASL_OK;
}

/* The client's first message */
static int client_first(client_context_t *text,
			sasl_client_params_t *params,
			sasl_interact_t **prompt_need,
			const char **clientout,
			unsigned *clientoutlen,
			sasl_out_params_t *oparams)
{
    const sasl_utils_t *utils = params->utils;
    const char *user = NULL, *authid = NULL, *port = NULL;
    sasl_secret_t *token = NULL;
    unsigned int free_token = 0;
    int user_result = SASL_OK, auth_result = SASL_OK, token_result = SASL_OK;
    unsigned len = 0;
    unsigned token_id = SASL_CB_BEARER_TOKEN;
    int r;

    if (params->props.min_ssf > params->external_ssf) {
	utils->seterror(utils->conn, 0, "SSF requested of %s plugin",
			text->mech->name);
	return SASL_TOOWEAK;
    }

    if (oparams->authid == NULL) {
	auth_result = _plug_get_authid(utils, &authid, prompt_need);
	if (auth_result != SASL_OK && auth_result != SASL_INTERACT)
	    return auth_result;
    }
    /* XOAUTH2 names only one user */
    if (oparams->user == NULL && !text->mech->xoauth2) {
	user_result = _plug_get_userid(utils, &user, prompt_need);
	if (user_result != SASL_OK && user_result != SASL_INTERACT)
	    return user_result;
    }
    /* When the application named this mechanism alone but can't give a
       token, it gives the token as the password: the person chose a
       bearer-token mechanism, so the secret they gave is a token. */
    if (params->explicit_mech) {
	sasl_getsecret_t *cb;
	void *cb_context;
	int found = utils->getcallback(utils->conn, SASL_CB_BEARER_TOKEN,
				       (sasl_callback_ft *) &cb, &cb_context);

	if (found != SASL_OK && found != SASL_INTERACT)
	    token_id = SASL_CB_PASS;
    }
    token_result = _plug_get_secret(utils, token_id,
				    &token, &free_token, prompt_need);
    if (token_result != SASL_OK && token_result != SASL_INTERACT)
	return token_result;

    if (prompt_need && *prompt_need) {
	utils->free(*prompt_need);
	*prompt_need = NULL;
    }

    if (user_result == SASL_INTERACT || auth_result == SASL_INTERACT ||
	token_result == SASL_INTERACT) {
	r = _plug_make_prompts(utils, prompt_need,
			       user_result == SASL_INTERACT ?
			       "Please enter your authorization name" : NULL,
			       NULL,
			       auth_result == SASL_INTERACT ?
			       "Please enter your authentication name" : NULL,
			       NULL,
			       token_result == SASL_INTERACT ?
			       "Please enter your OAuth bearer token" : NULL,
			       NULL,
			       NULL, NULL, NULL,
			       NULL, NULL, NULL);
	if (r != SASL_OK) goto cleanup;
	if (token_result == SASL_INTERACT && token_id != SASL_CB_PASS) {
	    /* _plug_make_prompts() only knows the password prompt */
	    sasl_interact_t *prompt = _plug_find_prompt(prompt_need,
							SASL_CB_PASS);

	    prompt->id = SASL_CB_BEARER_TOKEN;
	    prompt->challenge = "OAuth bearer token";
	}
	return SASL_INTERACT;
    }

    if (!token || token->len == 0) {
	utils->seterror(utils->conn, 0, "%s needs a bearer token",
			text->mech->name);
	r = SASL_BADPARAM;
	goto cleanup;
    }
    if (!is_b64token((const char *) token->data, token->len)) {
	utils->seterror(utils->conn, 0, "%s bearer token is malformed",
			text->mech->name);
	r = SASL_BADPARAM;
	goto cleanup;
    }

    if (user && *user) {
	r = params->canon_user(utils->conn, user, 0, SASL_CU_AUTHZID, oparams);
	if (r != SASL_OK) goto cleanup;
	r = params->canon_user(utils->conn, authid, 0, SASL_CU_AUTHID, oparams);
    } else {
	r = params->canon_user(utils->conn, authid, 0,
			       SASL_CU_AUTHID | SASL_CU_AUTHZID, oparams);
    }
    if (r != SASL_OK) goto cleanup;

    if (text->mech->xoauth2) {
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "user=");
	if (r == SASL_OK)
	    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
			   oparams->user);
	if (r == SASL_OK)
	    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
			   "\001");
	goto auth;
    }

    /* gs2-header, naming the authorization identity */
    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len, "n,a=");
    if (r == SASL_OK)
	r = append_saslname(utils, &text->out_buf, &text->out_buf_len, &len,
			    oparams->user);
    if (r == SASL_OK)
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       ",\001");
    if (r == SASL_OK && params->serverFQDN && *params->serverFQDN) {
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "host=");
	if (r == SASL_OK)
	    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
			   params->serverFQDN);
	if (r == SASL_OK)
	    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
			   "\001");
    }
    /* ipremoteport is "address;port" */
    if (params->ipremoteport) port = strrchr(params->ipremoteport, ';');
    if (r == SASL_OK && port && port[1]) {
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "port=");
	if (r == SASL_OK)
	    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
			   port + 1);
	if (r == SASL_OK)
	    r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
			   "\001");
    }
  auth:
    if (r == SASL_OK)
	r = append_raw(utils, &text->out_buf, &text->out_buf_len, &len,
		       "auth=Bearer ");
    if (r == SASL_OK) {
	r = _plug_buf_alloc(utils, &text->out_buf, &text->out_buf_len,
			    len + token->len + 3);
    }
    if (r != SASL_OK) goto cleanup;
    memcpy(text->out_buf + len, token->data, token->len);
    len += token->len;
    text->out_buf[len++] = KVSEP;
    text->out_buf[len++] = KVSEP;
    text->out_buf[len] = '\0';

    *clientout = text->out_buf;
    *clientoutlen = len;
    text->state = 1;
    r = SASL_CONTINUE;

  cleanup:
    if (free_token) _plug_free_secret(utils, &token);
    return r;
}

static int oauthbearer_client_mech_new(void *glob_context,
				       sasl_client_params_t *params,
				       void **conn_context)
{
    client_context_t *text;

    text = params->utils->malloc(sizeof(client_context_t));
    if (!text) {
	MEMERROR(params->utils);
	return SASL_NOMEM;
    }
    memset(text, 0, sizeof(client_context_t));
    text->mech = (const mech_t *) glob_context;
    *conn_context = text;
    return SASL_OK;
}

static int oauthbearer_client_mech_step(void *conn_context,
					sasl_client_params_t *params,
					const char *serverin,
					unsigned serverinlen,
					sasl_interact_t **prompt_need,
					const char **clientout,
					unsigned *clientoutlen,
					sasl_out_params_t *oparams)
{
    client_context_t *text = (client_context_t *) conn_context;
    const sasl_utils_t *utils = params->utils;

    *clientout = NULL;
    *clientoutlen = 0;

    switch (text->state) {
    case 0:
	/* OAUTHBEARER is client-first: a challenge before the initial
	   response must be empty (RFC 4422 section 5). */
	if (serverinlen != 0) {
	    utils->seterror(utils->conn, 0,
			    "Non-empty challenge received from %s server",
			    text->mech->name);
	    return SASL_BADPROT;
	}
	return client_first(text, params, prompt_need,
			    clientout, clientoutlen, oparams);

    case 1:
	if (serverinlen == 0) {
	    /* the server accepted the token */
	    break;
	} else {
	    /* RFC 7628 section 3.2.2: an error.  Report it, and send a
	       lone kvsep (XOAUTH2: an empty response) so the server can
	       fail the exchange. */
	    char *json = utils->malloc(serverinlen + 1);

	    if (!json) {
		MEMERROR(utils);
		return SASL_NOMEM;
	    }
	    memcpy(json, serverin, serverinlen);
	    json[serverinlen] = '\0';
	    utils->seterror(utils->conn, 0,
			    "%s server rejected the token: %s",
			    text->mech->name, json);
	    utils->free(json);

	    if (text->mech->xoauth2) {
		text->out_buf[0] = '\0';
		*clientoutlen = 0;
	    } else {
		text->out_buf[0] = KVSEP;
		*clientoutlen = 1;
	    }
	    *clientout = text->out_buf;
	    text->state = 2;
	    return SASL_CONTINUE;
	}

    default:
	utils->seterror(utils->conn, 0, "%s server continued after an error",
			text->mech->name);
	return SASL_BADPROT;
    }

    oparams->doneflag = 1;
    oparams->mech_ssf = 0;
    oparams->maxoutbuf = 0;
    oparams->encode_context = NULL;
    oparams->encode = NULL;
    oparams->decode_context = NULL;
    oparams->decode = NULL;
    oparams->param_version = 0;

    return SASL_OK;
}

static void oauthbearer_client_mech_dispose(void *conn_context,
					    const sasl_utils_t *utils)
{
    client_context_t *text = (client_context_t *) conn_context;

    if (!text) return;
    if (text->out_buf) {
	/* it holds the token */
	memset(text->out_buf, 0, text->out_buf_len);
	utils->free(text->out_buf);
    }
    utils->free(text);
}

/* Only offered when the application can supply a token, or names the
   mechanism alone and can supply a password (see have_prompts()) */
static const unsigned long oauthbearer_client_prompts[] = {
    SASL_CB_AUTHNAME,
    SASL_CB_BEARER_TOKEN,
    SASL_CB_LIST_END
};

static sasl_client_plug_t oauthbearer_client_plugins[] =
{
    {
	"OAUTHBEARER",			/* mech_name */
	0,				/* max_ssf */
	SASL_SEC_NOANONYMOUS
	| SASL_SEC_PASS_CREDENTIALS,	/* security_flags */
	SASL_FEAT_WANT_CLIENT_FIRST
	| SASL_FEAT_ALLOWS_PROXY,	/* features */
	oauthbearer_client_prompts,	/* required_prompts */
	(void *) &oauthbearer_mech,	/* glob_context */
	&oauthbearer_client_mech_new,	/* mech_new */
	&oauthbearer_client_mech_step,	/* mech_step */
	&oauthbearer_client_mech_dispose, /* mech_dispose */
	NULL,				/* mech_free */
	NULL,				/* idle */
	NULL,				/* spare */
	NULL				/* spare */
    },
    {
	"XOAUTH2",			/* mech_name */
	0,				/* max_ssf */
	SASL_SEC_NOANONYMOUS
	| SASL_SEC_PASS_CREDENTIALS,	/* security_flags */
	SASL_FEAT_WANT_CLIENT_FIRST,	/* features */
	oauthbearer_client_prompts,	/* required_prompts */
	(void *) &xoauth2_mech,		/* glob_context */
	&oauthbearer_client_mech_new,	/* mech_new */
	&oauthbearer_client_mech_step,	/* mech_step */
	&oauthbearer_client_mech_dispose, /* mech_dispose */
	NULL,				/* mech_free */
	NULL,				/* idle */
	NULL,				/* spare */
	NULL				/* spare */
    }
};

int oauthbearer_client_plug_init(const sasl_utils_t *utils,
				 int maxversion,
				 int *out_version,
				 sasl_client_plug_t **pluglist,
				 int *plugcount)
{
    if (maxversion < SASL_CLIENT_PLUG_VERSION) {
	SETERROR(utils, "OAUTHBEARER version mismatch");
	return SASL_BADVERS;
    }

    *out_version = SASL_CLIENT_PLUG_VERSION;
    *pluglist = oauthbearer_client_plugins;
    *plugcount = 2;

    return SASL_OK;
}
