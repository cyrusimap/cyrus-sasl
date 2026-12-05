/* sasl_checkpass() with a NULL user.
 *
 * With no user, sasl_checkpass() reports whether the connection's
 * security properties allow a plaintext password (#168), as they would
 * for PLAIN: SASL_SEC_NOPLAINTEXT needs an external security layer,
 * min_ssf must be met by the external layer, and flags plaintext can't
 * offer rule it out.
 *
 * Exit status: 0 on success, 1 on failure.
 */

#include "config.h"

#include <stdio.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

static int failures = 0;

/* No plugins are needed, and installed ones may not match this build. */
static int t_getpath(void *context __attribute__((unused)),
                     const char **path)
{
    *path = "/nonexistent";
    return SASL_OK;
}

static const sasl_callback_t callbacks[] = {
    { SASL_CB_GETPATH, (sasl_callback_ft) &t_getpath, NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

/* check DESCRIPTION SECURITY_FLAGS MIN_SSF EXTERNAL_SSF WANT */
static void check(const char *what, unsigned flags, sasl_ssf_t min_ssf,
                  sasl_ssf_t ext_ssf, int want)
{
    sasl_conn_t *conn = NULL;
    sasl_security_properties_t secprops;
    int r;

    r = sasl_server_new("test", "localhost", NULL, NULL, NULL, NULL, 0, &conn);
    if (r != SASL_OK) {
        printf("FAIL: %s: sasl_server_new: %d\n", what, r);
        failures++;
        return;
    }

    memset(&secprops, 0, sizeof(secprops));
    secprops.min_ssf = min_ssf;
    secprops.max_ssf = 256;
    secprops.maxbufsize = 65536;
    secprops.security_flags = flags;
    sasl_setprop(conn, SASL_SEC_PROPS, &secprops);
    if (ext_ssf) {
        sasl_setprop(conn, SASL_SSF_EXTERNAL, &ext_ssf);
    }

    r = sasl_checkpass(conn, NULL, 0, NULL, 0);
    if (r != want) {
        printf("FAIL: %s: got %d (%s), want %d (%s)\n", what,
               r, sasl_errstring(r, NULL, NULL),
               want, sasl_errstring(want, NULL, NULL));
        failures++;
    } else {
        printf("PASS: %s\n", what);
    }
    sasl_dispose(&conn);
}

int main(void)
{
    int r;

    r = sasl_server_init(callbacks, "t_checkpass");
    if (r != SASL_OK) {
        printf("FAIL: sasl_server_init: %d\n", r);
        return 1;
    }

    check("no restrictions", 0, 0, 0, SASL_OK);
    check("NOANONYMOUS and PASS_CREDENTIALS",
          SASL_SEC_NOANONYMOUS | SASL_SEC_PASS_CREDENTIALS, 0, 0, SASL_OK);
    check("NOPLAINTEXT without TLS", SASL_SEC_NOPLAINTEXT, 0, 0, SASL_ENCRYPT);
    check("NOPLAINTEXT with TLS", SASL_SEC_NOPLAINTEXT, 0, 256, SASL_OK);
    check("min_ssf without TLS", 0, 56, 0, SASL_TOOWEAK);
    check("min_ssf with TLS", 0, 56, 256, SASL_OK);
    check("NODICTIONARY", SASL_SEC_NODICTIONARY, 0, 256, SASL_NOMECH);
    check("MUTUAL_AUTH", SASL_SEC_MUTUAL_AUTH, 0, 256, SASL_NOMECH);

    r = sasl_checkpass(NULL, NULL, 0, NULL, 0);
    if (r != SASL_OK) {
        printf("FAIL: no connection: got %d, want SASL_OK\n", r);
        failures++;
    } else {
        printf("PASS: no connection\n");
    }

    sasl_server_done();
    return failures ? 1 : 0;
}
