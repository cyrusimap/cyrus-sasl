/* sasl_server_new() / sasl_client_new() error path test.
 *
 * When either call fails after allocating the connection, it must free
 * everything it allocated and set *pconn to NULL.  Run under
 * --enable-sanitizers, LeakSanitizer reports anything left behind.
 *
 * Exit status: 0 on success, 1 on failure.
 */

#include "config.h"

#include <stdio.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

static int failures = 0;

static int t_getopt(void *context __attribute__((unused)),
                    const char *plugin_name __attribute__((unused)),
                    const char *option,
                    const char **result,
                    unsigned *len)
{
    if (strcmp(option, "client_mech_list") == 0 ||
        strcmp(option, "mech_list") == 0) {
        *result = "NO-SUCH-MECH";
        if (len) *len = 0;
        return SASL_OK;
    }
    return SASL_FAIL;
}

/* No plugins are needed, and installed ones may not match this build. */
static int t_getpath(void *context __attribute__((unused)),
                     const char **path)
{
    *path = "/nonexistent";
    return SASL_OK;
}

static const sasl_callback_t callbacks[] = {
    { SASL_CB_GETOPT, (sasl_callback_ft) &t_getopt, NULL },
    { SASL_CB_GETPATH, (sasl_callback_ft) &t_getpath, NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

static void check(const char *what, int result, int want, sasl_conn_t *conn)
{
    if (result != want || conn != NULL) {
        printf("FAIL: %s: result %d (want %d), conn %s\n",
               what, result, want, conn ? "set" : "NULL");
        failures++;
        sasl_dispose(&conn);
    } else {
        printf("PASS: %s\n", what);
    }
}

int main(void)
{
    sasl_conn_t *conn;
    int r;

    r = sasl_server_init(callbacks, "t_connerr");
    if (r != SASL_OK) {
        printf("FAIL: sasl_server_init: %d\n", r);
        return 1;
    }
    r = sasl_client_init(callbacks);
    if (r != SASL_OK) {
        printf("FAIL: sasl_client_init: %d\n", r);
        return 1;
    }

    /* _sasl_conn_init() rejects a malformed address. */
    conn = (sasl_conn_t *) &conn;
    r = sasl_server_new("test", "localhost", "realm", "not-an-address",
                        NULL, NULL, 0, &conn);
    check("server, bad local address", r, SASL_BADPARAM, conn);

    conn = (sasl_conn_t *) &conn;
    r = sasl_client_new("test", "localhost", "not-an-address", NULL,
                        NULL, 0, &conn);
    check("client, bad local address", r, SASL_BADPARAM, conn);

    /* Fails after cparams, utils and the global callbacks are set up. */
    conn = (sasl_conn_t *) &conn;
    r = sasl_client_new("test", "localhost", NULL, NULL, NULL, 0, &conn);
    check("client, no usable mechanism", r, SASL_NOMECH, conn);

    sasl_client_done();
    sasl_server_done();

    return failures ? 1 : 0;
}
