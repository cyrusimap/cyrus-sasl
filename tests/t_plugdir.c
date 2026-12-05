/* Loading plugins from the directory named by the getpath callback.
 *
 * The path is UTF-8, so on Windows a directory whose name isn't in the
 * ANSI code page must still work (#560).  T_PLUGINDIR names the
 * directory; on Windows it's read as a wide string and passed on as
 * UTF-8, as an application would.
 *
 * Exit status: 0 on success, 1 on failure, 77 when ANONYMOUS is built
 * into the library, so the directory doesn't matter.
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif

#include <sasl.h>
#include <saslplug.h>

static const char *plugindir;

static int t_getpath(void *context __attribute__((unused)),
                     const char **path)
{
    *path = plugindir;
    return SASL_OK;
}

static const sasl_callback_t callbacks[] = {
    { SASL_CB_GETPATH, (sasl_callback_ft) &t_getpath, NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

/* Start ANONYMOUS with plugins from DIR */
static int start_anonymous(const char *dir)
{
    sasl_conn_t *conn = NULL;
    const char *out, *mech;
    unsigned len;
    int r;

    plugindir = dir;
    r = sasl_client_init(callbacks);
    if (r != SASL_OK) {
        printf("FAIL: sasl_client_init: %s\n", sasl_errstring(r, NULL, NULL));
        exit(1);
    }
    r = sasl_client_new("test", "localhost", NULL, NULL, NULL, 0, &conn);
    if (r == SASL_OK) {
        r = sasl_client_start(conn, "ANONYMOUS", NULL, &out, &len, &mech);
        sasl_dispose(&conn);
    }
    sasl_client_done();
    return r;
}

int main(void)
{
    char *dir = NULL;
    int r;

#ifdef _WIN32
    {
        const wchar_t *wdir = _wgetenv(L"T_PLUGINDIR");
        int n;

        if (wdir && *wdir) {
            n = WideCharToMultiByte(CP_UTF8, 0, wdir, -1, NULL, 0, NULL, NULL);
            dir = malloc(n);
            if (!dir || !WideCharToMultiByte(CP_UTF8, 0, wdir, -1, dir, n,
                                             NULL, NULL)) {
                printf("FAIL: can't convert T_PLUGINDIR to UTF-8\n");
                return 1;
            }
        }
    }
#else
    dir = getenv("T_PLUGINDIR");
#endif
    if (!dir || !*dir) {
        printf("FAIL: set T_PLUGINDIR\n");
        return 1;
    }

    r = start_anonymous("/nonexistent");
    if (r != SASL_NOMECH) {
        printf("SKIP: ANONYMOUS without plugins: %s\n",
               sasl_errstring(r, NULL, NULL));
        return 77;
    }

    r = start_anonymous(dir);
    if (r != SASL_OK && r != SASL_CONTINUE) {
        printf("FAIL: ANONYMOUS from %s: %s\n", dir,
               sasl_errstring(r, NULL, NULL));
        return 1;
    }
    printf("PASS: ANONYMOUS from %s\n", dir);
    return 0;
}
