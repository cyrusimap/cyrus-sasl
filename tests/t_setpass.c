/* sasl_setpass() test.
 *
 * sasl_setpass() must store the new password, and only that, whatever
 * the connection has looked up before (#295).  An in-memory auxprop
 * plugin answers lookups and records what it is asked to store; the test
 * checks a password and fetches an extra property on a connection, then
 * sets a new password on it.
 *
 * Exit status: 0 on success, 1 on failure.
 */

#include "config.h"

#include <stdio.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

static int failures = 0;
static char stored[1024];
static int store_calls = 0;

static void fail(const char *what)
{
    printf("FAIL: %s\n", what);
    failures++;
}

static void pass(const char *what)
{
    printf("PASS: %s\n", what);
}

/* ---- in-memory auxprop plugin: bob, password "old", mail "bob@test" ---- */

static int memdb_lookup(void *glob_context __attribute__((unused)),
                        sasl_server_params_t *sparams,
                        unsigned flags,
                        const char *user, unsigned ulen)
{
    const struct propval *cur;

    if (ulen != 3 || memcmp(user, "bob", 3) != 0) return SASL_NOUSER;

    for (cur = sparams->utils->prop_get(sparams->propctx); cur->name; cur++) {
        const char *name = cur->name;

        if (flags & SASL_AUXPROP_AUTHZID) {
            if (name[0] == '*') continue;
        } else {
            if (name[0] != '*') continue;
            name++;
        }
        if (cur->values && !(flags & SASL_AUXPROP_OVERRIDE)) continue;
        if (strcmp(name, SASL_AUX_PASSWORD_PROP) == 0) {
            sparams->utils->prop_set(sparams->propctx, cur->name, "old", 3);
        } else if (strcmp(name, "mail") == 0) {
            sparams->utils->prop_set(sparams->propctx, cur->name, "bob@test", 8);
        }
    }
    return SASL_OK;
}

/* Record every property it is asked to store as "name=value;" */
static int memdb_store(void *glob_context __attribute__((unused)),
                       sasl_server_params_t *sparams,
                       struct propctx *ctx,
                       const char *user __attribute__((unused)),
                       unsigned ulen __attribute__((unused)))
{
    const struct propval *cur;
    size_t len;

    if (!ctx) return SASL_OK;   /* "can you store?" */

    store_calls++;
    stored[0] = '\0';
    for (cur = sparams->utils->prop_get(ctx); cur->name; cur++) {
        len = strlen(stored);
        snprintf(stored + len, sizeof(stored) - len, "%s=%s;", cur->name,
                 cur->values && cur->values[0] ? cur->values[0] : "(none)");
    }
    return SASL_OK;
}

static sasl_auxprop_plug_t memdb_plugin = {
    0, 0, NULL, NULL, memdb_lookup, "memdb", memdb_store
};

static int memdb_init(const sasl_utils_t *utils __attribute__((unused)),
                      int max_version, int *out_version,
                      sasl_auxprop_plug_t **plug,
                      const char *plugname __attribute__((unused)))
{
    if (max_version < SASL_AUXPROP_PLUG_VERSION) return SASL_BADVERS;
    *out_version = SASL_AUXPROP_PLUG_VERSION;
    *plug = &memdb_plugin;
    return SASL_OK;
}

/* ---- callbacks ---- */

static int t_getopt(void *context __attribute__((unused)),
                    const char *plugin_name __attribute__((unused)),
                    const char *option,
                    const char **result,
                    unsigned *len)
{
    if (strcmp(option, "auxprop_plugin") == 0) {
        *result = "memdb";
    } else if (strcmp(option, "pwcheck_method") == 0) {
        *result = "auxprop";
    } else {
        return SASL_FAIL;
    }
    if (len) *len = 0;
    return SASL_OK;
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

int main(void)
{
    sasl_conn_t *conn = NULL;
    const char *extra[] = { "mail", NULL };
    struct propctx *props = NULL;
    struct propval pv[2];
    const char *names[] = { "mail", NULL };
    int r;

    r = sasl_auxprop_add_plugin("memdb", &memdb_init);
    if (r != SASL_OK) {
        printf("FAIL: sasl_auxprop_add_plugin: %d\n", r);
        return 1;
    }
    r = sasl_server_init(callbacks, "t_setpass");
    if (r != SASL_OK) {
        printf("FAIL: sasl_server_init: %d\n", r);
        return 1;
    }
    r = sasl_server_new("test", "localhost", NULL, NULL, NULL, NULL, 0, &conn);
    if (r != SASL_OK) {
        printf("FAIL: sasl_server_new: %d\n", r);
        return 1;
    }

    /* The application asks for an extra property and checks a password */
    sasl_auxprop_request(conn, extra);
    r = sasl_checkpass(conn, "bob", 3, "old", 3);
    if (r != SASL_OK) {
        printf("FAIL: sasl_checkpass: %d\n", r);
        return 1;
    }

    r = sasl_setpass(conn, "bob", "new", 3, NULL, 0, 0);
    if (r != SASL_OK) {
        fail("sasl_setpass returns SASL_OK");
    } else {
        pass("sasl_setpass returns SASL_OK");
    }

    if (store_calls == 1 && strcmp(stored, SASL_AUX_PASSWORD_PROP "=new;") == 0) {
        pass("only the new password is stored");
    } else {
        printf("FAIL: only the new password is stored: %d store(s), last \"%s\"\n",
               store_calls, stored);
        failures++;
    }

    /* The connection's own properties are left alone */
    props = sasl_auxprop_getctx(conn);
    if (props && prop_getnames(props, names, pv) == 1 &&
        pv[0].values && pv[0].values[0] &&
        strcmp(pv[0].values[0], "bob@test") == 0) {
        pass("the connection's properties are unchanged");
    } else {
        fail("the connection's properties are unchanged");
    }

    sasl_dispose(&conn);
    sasl_server_done();

    return failures ? 1 : 0;
}
