/* Compatibility with plugins built for 2.1.28.
 *
 * 1. sasl_utils_t keeps 2.1.28's layout.  Plugins call through it by
 *    offset, and every 2.1.28 plugin uses it in its init function, before
 *    the library can check the plugin's version.  A member that moves
 *    makes them call the wrong function.
 *
 * 2. The library doesn't load CRAM-MD5 or DIGEST-MD5.  Their 2.1.28
 *    plugins call MD5 functions sasl_utils_t no longer provides.  A
 *    skipped mechanism's mech_free must still run.
 *
 * Exit status: 0 on success, 1 on failure.
 */

#include "config.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

static int failures = 0;

#define FAIL(...) do { printf("FAIL: " __VA_ARGS__); printf("\n"); \
                       failures++; } while (0)

/* sasl_utils_t as 2.1.28 declared it, with every pointer made generic. */
typedef void (*fp_t)(void);

struct utils_2_1_28 {
    int version;
    void *conn;
    void *rpool;
    void *getopt_context;
    fp_t getopt;
    fp_t malloc;
    fp_t calloc;
    fp_t realloc;
    fp_t free;
    fp_t mutex_alloc;
    fp_t mutex_lock;
    fp_t mutex_unlock;
    fp_t mutex_free;
    fp_t MD5Init;
    fp_t MD5Update;
    fp_t MD5Final;
    fp_t hmac_md5;
    fp_t hmac_md5_init;
    fp_t hmac_md5_final;
    fp_t hmac_md5_precalc;
    fp_t hmac_md5_import;
    fp_t mkchal;
    fp_t utf8verify;
    fp_t rand;
    fp_t churn;
    fp_t checkpass;
    fp_t decode64;
    fp_t encode64;
    fp_t erasebuffer;
    fp_t getprop;
    fp_t setprop;
    fp_t getcallback;
    fp_t log;
    fp_t seterror;
    fp_t spare_fptr;
    fp_t prop_new;
    fp_t prop_dup;
    fp_t prop_request;
    fp_t prop_get;
    fp_t prop_getnames;
    fp_t prop_clear;
    fp_t prop_dispose;
    fp_t prop_format;
    fp_t prop_set;
    fp_t prop_setvals;
    fp_t prop_erase;
    fp_t auxprop_store;
    fp_t spare_fptr1;
    fp_t spare_fptr2;
};

#define SAME(m) do { \
    if (offsetof(sasl_utils_t, m) != offsetof(struct utils_2_1_28, m)) \
        FAIL("sasl_utils_t.%s at %zu, 2.1.28 had it at %zu", #m, \
             offsetof(sasl_utils_t, m), \
             offsetof(struct utils_2_1_28, m)); \
} while (0)

static void check_layout(void)
{
    int before = failures;

    SAME(version); SAME(conn); SAME(rpool); SAME(getopt_context);
    SAME(getopt); SAME(malloc); SAME(calloc); SAME(realloc); SAME(free);
    SAME(mutex_alloc); SAME(mutex_lock); SAME(mutex_unlock);
    SAME(mutex_free);
    if (offsetof(sasl_utils_t, reserved_md5) !=
        offsetof(struct utils_2_1_28, MD5Init))
        FAIL("sasl_utils_t.reserved_md5 doesn't replace MD5Init");
    SAME(mkchal); SAME(utf8verify); SAME(rand); SAME(churn);
    SAME(checkpass); SAME(decode64); SAME(encode64); SAME(erasebuffer);
    SAME(getprop); SAME(setprop); SAME(getcallback); SAME(log);
    SAME(seterror); SAME(spare_fptr); SAME(prop_new); SAME(prop_dup);
    SAME(prop_request); SAME(prop_get); SAME(prop_getnames);
    SAME(prop_clear); SAME(prop_dispose); SAME(prop_format);
    SAME(prop_set); SAME(prop_setvals); SAME(prop_erase);
    SAME(auxprop_store);
    if (offsetof(sasl_utils_t, get_registry_value) !=
        offsetof(struct utils_2_1_28, spare_fptr1))
        FAIL("sasl_utils_t.get_registry_value doesn't replace spare_fptr1");
    if (sizeof(sasl_utils_t) < sizeof(struct utils_2_1_28))
        FAIL("sasl_utils_t is smaller than in 2.1.28");

    if (failures == before)
        printf("PASS: sasl_utils_t keeps the 2.1.28 layout\n");
}

/* A plugin offering a removed mechanism next to a current one. */
static int server_frees, client_frees;

static void server_free(void *glob_context __attribute__((unused)),
                        const sasl_utils_t *utils __attribute__((unused)))
{
    server_frees++;
}

static void client_free(void *glob_context __attribute__((unused)),
                        const sasl_utils_t *utils __attribute__((unused)))
{
    client_frees++;
}

static int unused_new(void *g __attribute__((unused)),
                      void *p __attribute__((unused)),
                      const char *c __attribute__((unused)),
                      unsigned l __attribute__((unused)),
                      void **ctx __attribute__((unused)))
{
    return SASL_FAIL;
}

static int unused_cnew(void *g __attribute__((unused)),
                       void *p __attribute__((unused)),
                       void **ctx __attribute__((unused)))
{
    return SASL_FAIL;
}

static const unsigned long no_prompts[] = { SASL_CB_LIST_END };
static sasl_server_plug_t server_plugs[2];
static sasl_client_plug_t client_plugs[2];

static void make_plugs(void)
{
    const char *names[2] = { "CRAM-MD5", "X-OLDPLUG-TEST" };
    int i;

    for (i = 0; i < 2; i++) {
        server_plugs[i].mech_name = names[i];
        server_plugs[i].mech_new =
            (int (*)(void *, sasl_server_params_t *, const char *,
                     unsigned, void **)) unused_new;
        server_plugs[i].mech_free = server_free;

        client_plugs[i].mech_name = names[i];
        client_plugs[i].mech_new =
            (int (*)(void *, sasl_client_params_t *, void **)) unused_cnew;
        client_plugs[i].mech_free = client_free;
        client_plugs[i].required_prompts = no_prompts;
    }
}

static int server_init(const sasl_utils_t *utils __attribute__((unused)),
                       int maxversion __attribute__((unused)),
                       int *out_version, sasl_server_plug_t **pluglist,
                       int *plugcount)
{
    *out_version = SASL_SERVER_PLUG_VERSION;
    *pluglist = server_plugs;
    *plugcount = 2;
    return SASL_OK;
}

static int client_init(const sasl_utils_t *utils __attribute__((unused)),
                       int maxversion __attribute__((unused)),
                       int *out_version, sasl_client_plug_t **pluglist,
                       int *plugcount)
{
    *out_version = SASL_CLIENT_PLUG_VERSION;
    *pluglist = client_plugs;
    *plugcount = 2;
    return SASL_OK;
}

/* Load no plugins from disk: installed ones may not match this build. */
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

static int listed(const char *list, const char *mech)
{
    size_t n = strlen(mech);
    const char *p;

    for (p = list; (p = strstr(p, mech)) != NULL; p += n) {
        if ((p == list || p[-1] == ' ') && (p[n] == ' ' || p[n] == '\0'))
            return 1;
    }
    return 0;
}

static void check_removed_mechs(void)
{
    sasl_conn_t *conn = NULL;
    const char *list;
    int r, before = failures;

    make_plugs();

    if ((r = sasl_server_init(callbacks, "t_oldplug")) != SASL_OK ||
        (r = sasl_client_init(callbacks)) != SASL_OK) {
        FAIL("sasl_*_init: %d", r);
        return;
    }

    if ((r = sasl_server_add_plugin("oldplug", server_init)) != SASL_OK)
        FAIL("sasl_server_add_plugin: %d", r);
    if ((r = sasl_client_add_plugin("oldplug", client_init)) != SASL_OK)
        FAIL("sasl_client_add_plugin: %d", r);

    r = sasl_server_new("test", "localhost", NULL, NULL, NULL, NULL, 0,
                        &conn);
    if (r != SASL_OK) {
        FAIL("sasl_server_new: %d", r);
    } else {
        r = sasl_listmech(conn, NULL, "", " ", "", &list, NULL, NULL);
        if (r != SASL_OK) {
            FAIL("server sasl_listmech: %d", r);
        } else {
            if (listed(list, "CRAM-MD5"))
                FAIL("server loaded CRAM-MD5: %s", list);
            if (!listed(list, "X-OLDPLUG-TEST"))
                FAIL("server skipped X-OLDPLUG-TEST: %s", list);
        }
        sasl_dispose(&conn);
    }
    if (server_frees != 1)
        FAIL("server mech_free ran %d times before sasl_server_done, want 1",
             server_frees);

    r = sasl_client_new("test", "localhost", NULL, NULL, NULL, 0, &conn);
    if (r != SASL_OK) {
        FAIL("sasl_client_new: %d", r);
    } else {
        r = sasl_listmech(conn, NULL, "", " ", "", &list, NULL, NULL);
        if (r != SASL_OK) {
            FAIL("client sasl_listmech: %d", r);
        } else {
            if (listed(list, "CRAM-MD5"))
                FAIL("client loaded CRAM-MD5: %s", list);
            if (!listed(list, "X-OLDPLUG-TEST"))
                FAIL("client skipped X-OLDPLUG-TEST: %s", list);
        }
        sasl_dispose(&conn);
    }
    if (client_frees != 1)
        FAIL("client mech_free ran %d times before sasl_client_done, want 1",
             client_frees);

    sasl_client_done();
    sasl_server_done();

    if (server_frees != 2 || client_frees != 2)
        FAIL("mech_free ran %d/%d times in all, want 2/2",
             server_frees, client_frees);

    if (failures == before)
        printf("PASS: CRAM-MD5 and DIGEST-MD5 plugins aren't loaded\n");
}

int main(void)
{
    check_layout();
    check_removed_mechs();

    return failures ? 1 : 0;
}
