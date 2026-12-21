/* Two plugins that provide the same mechanism.
 *
 * The server uses the one whose plugin name sorts first, of those whose
 * mech_avail lets the connection use them, and lists the mechanism once.
 * When the first can't be used, it falls through to the other one
 * instead of failing.  The same holds when the mech_list option names
 * the mechanism.
 *
 * "zeta" is registered before "alpha", and plugins that compare equal
 * keep the order they were added in, so the library's mechanism list has
 * "zeta" first: picking "alpha" shows that the plugin name decides, not
 * the order in that list.
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

#define MECH "T-DUP"

static int failures = 0;

#define CHECK(what, cond) do {					\
	if (cond) printf("PASS: %s\n", what);			\
	else { printf("FAIL: %s (line %d)\n", what, __LINE__);	\
	       failures++; }					\
    } while (0)

/* Whether each plugin is available, and which one mech_new ran for */
static int alpha_avail, zeta_avail;
static const char *used;

static const char *mech_list = NULL;

static int t_mech_new(void *glob_context,
		      sasl_server_params_t *sparams __attribute__((unused)),
		      const char *challenge __attribute__((unused)),
		      unsigned challen __attribute__((unused)),
		      void **conn_context)
{
    used = (const char *) glob_context;
    *conn_context = NULL;
    return SASL_OK;
}

static int t_mech_step(void *conn_context __attribute__((unused)),
		       sasl_server_params_t *sparams __attribute__((unused)),
		       const char *clientin __attribute__((unused)),
		       unsigned clientinlen __attribute__((unused)),
		       const char **serverout,
		       unsigned *serveroutlen,
		       sasl_out_params_t *oparams __attribute__((unused)))
{
    *serverout = "";
    *serveroutlen = 0;
    return SASL_CONTINUE;
}

static int t_mech_avail(void *glob_context,
			sasl_server_params_t *sparams __attribute__((unused)),
			void **conn_context __attribute__((unused)))
{
    int avail = !strcmp((const char *) glob_context, "alpha")
	? alpha_avail : zeta_avail;

    return avail ? SASL_OK : SASL_NOMECH;
}

#define PLUG(name) {							\
	MECH, 0, SASL_SEC_NOANONYMOUS, 0, (void *) name,		\
	&t_mech_new, &t_mech_step, NULL, NULL, NULL, NULL, NULL,	\
	&t_mech_avail, NULL						\
    }

static sasl_server_plug_t alpha_plug[] = { PLUG("alpha") };
static sasl_server_plug_t zeta_plug[] = { PLUG("zeta") };

static int plug_init(sasl_server_plug_t *plug, int max_version,
		     int *out_version, sasl_server_plug_t **pluglist,
		     int *plugcount)
{
    if (max_version < SASL_SERVER_PLUG_VERSION) return SASL_BADVERS;
    *out_version = SASL_SERVER_PLUG_VERSION;
    *pluglist = plug;
    *plugcount = 1;
    return SASL_OK;
}

static int alpha_init(const sasl_utils_t *utils __attribute__((unused)),
		      int max_version, int *out_version,
		      sasl_server_plug_t **pluglist, int *plugcount)
{
    return plug_init(alpha_plug, max_version, out_version, pluglist,
		     plugcount);
}

static int zeta_init(const sasl_utils_t *utils __attribute__((unused)),
		     int max_version, int *out_version,
		     sasl_server_plug_t **pluglist, int *plugcount)
{
    return plug_init(zeta_plug, max_version, out_version, pluglist,
		     plugcount);
}

static int t_getpath(void *context __attribute__((unused)),
		     const char **path)
{
    /* no plugins from disk */
    *path = "/nonexistent";
    return SASL_OK;
}

static int t_getopt(void *context __attribute__((unused)),
		    const char *plugin_name __attribute__((unused)),
		    const char *option,
		    const char **result,
		    unsigned *len)
{
    if (!strcmp(option, "mech_list") && mech_list) {
	*result = mech_list;
	if (len) *len = (unsigned) strlen(mech_list);
	return SASL_OK;
    }
    return SASL_FAIL;
}

static sasl_callback_t callbacks[] = {
    { SASL_CB_GETPATH, SASL_CB_PROC(&t_getpath), NULL },
    { SASL_CB_GETOPT, SASL_CB_PROC(&t_getopt), NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

/* How many times MECH is in the list the server offers */
static int times_listed(sasl_conn_t *conn)
{
    const char *list, *p;
    size_t len = strlen(MECH);
    int n = 0;

    if (sasl_listmech(conn, NULL, "", " ", "", &list, NULL, NULL)
	!= SASL_OK) {
	return -1;
    }
    for (p = list; (p = strstr(p, MECH)) != NULL; p += len) {
	if ((p == list || p[-1] == ' ') && (p[len] == '\0' || p[len] == ' '))
	    n++;
    }
    return n;
}

/* Start MECH with the given plugins available; return what
   sasl_server_start() did and set *listed */
static int try(int alpha, int zeta, int *listed)
{
    sasl_conn_t *conn;
    const char *out;
    unsigned outlen;
    int r;

    alpha_avail = alpha;
    zeta_avail = zeta;
    used = NULL;

    r = sasl_server_new("test", "localhost", NULL, NULL, NULL, NULL, 0,
			&conn);
    if (r != SASL_OK) {
	printf("FAIL: sasl_server_new: %d\n", r);
	exit(1);
    }
    *listed = times_listed(conn);
    r = sasl_server_start(conn, MECH, NULL, 0, &out, &outlen);
    sasl_dispose(&conn);
    return r;
}

static void run(const char *how)
{
    char what[128];
    int r, listed;

    r = try(1, 1, &listed);
    snprintf(what, sizeof(what), "%s: both available, alpha is used", how);
    CHECK(what, r == SASL_CONTINUE && used && !strcmp(used, "alpha"));
    snprintf(what, sizeof(what), "%s: both available, listed once", how);
    CHECK(what, listed == 1);

    r = try(0, 1, &listed);
    snprintf(what, sizeof(what), "%s: alpha unavailable, zeta is used", how);
    CHECK(what, r == SASL_CONTINUE && used && !strcmp(used, "zeta"));
    snprintf(what, sizeof(what), "%s: alpha unavailable, listed once", how);
    CHECK(what, listed == 1);

    r = try(1, 0, &listed);
    snprintf(what, sizeof(what), "%s: zeta unavailable, alpha is used", how);
    CHECK(what, r == SASL_CONTINUE && used && !strcmp(used, "alpha"));

    r = try(0, 0, &listed);
    snprintf(what, sizeof(what), "%s: neither available, start fails", how);
    CHECK(what, r == SASL_NOMECH && !used);
    snprintf(what, sizeof(what), "%s: neither available, not listed", how);
    CHECK(what, listed == 0);
}

int main(void)
{
    int r;

    r = sasl_server_init(callbacks, "t_dupmech");
    if (r != SASL_OK) {
	printf("FAIL: sasl_server_init: %d\n", r);
	return 1;
    }
    r = sasl_server_add_plugin("zeta", &zeta_init);
    if (r == SASL_OK) r = sasl_server_add_plugin("alpha", &alpha_init);
    if (r != SASL_OK) {
	printf("FAIL: sasl_server_add_plugin: %d\n", r);
	return 1;
    }

    run("all mechs");
    mech_list = MECH;
    run("mech_list");

    sasl_server_done();
    return failures ? 1 : 0;
}
