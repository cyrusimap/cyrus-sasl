/* The default logger's syslog facility (#259).
 *
 * With no SASL_CB_LOG callback the library logs with syslog(3), at the
 * facility named by the syslog_facility option, or LOG_AUTH.  This
 * program defines syslog() itself to see the priority the library
 * passes.  Where the library's calls don't reach it (no symbol
 * interposition, or no syslog), the test is skipped.
 *
 * Exit status: 0 on success, 1 on failure, 77 when skipped.
 */

#include "config.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#ifdef HAVE_SYSLOG
#include <syslog.h>
#endif

#include <sasl.h>
#include <saslplug.h>

#ifndef HAVE_SYSLOG
int main(void)
{
    printf("SKIP: no syslog\n");
    return 77;
}
#else

static int last_priority = -1;

void syslog(int priority, const char *format, ...)
{
    (void) format;
    last_priority = priority;
}

/* What glibc's syslog() becomes under _FORTIFY_SOURCE */
void __syslog_chk(int priority, int flag, const char *format, ...);
void __syslog_chk(int priority, int flag, const char *format, ...)
{
    (void) flag;
    (void) format;
    last_priority = priority;
}

static const char *facility;

static int t_getopt(void *context __attribute__((unused)),
                    const char *plugin_name __attribute__((unused)),
                    const char *option,
                    const char **result, unsigned *len)
{
    if (!strcmp(option, "log_level")) {
        *result = "1";
    } else if (!strcmp(option, "pwcheck_method")) {
        *result = "no-such-verifier";
    } else if (!strcmp(option, "syslog_facility") && facility) {
        *result = facility;
    } else {
        return SASL_FAIL;
    }
    if (len) *len = (unsigned) strlen(*result);
    return SASL_OK;
}

static int t_getpath(void *context __attribute__((unused)),
                     const char **path)
{
    *path = "/nonexistent";
    return SASL_OK;
}

static const sasl_callback_t callbacks[] = {
    { SASL_CB_GETPATH, (sasl_callback_ft) &t_getpath, NULL },
    { SASL_CB_GETOPT, (sasl_callback_ft) &t_getopt, NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

static int failures = 0;
static int skipped = 0;

static void check(const char *name, int want)
{
    sasl_conn_t *conn = NULL;
    int r;

    facility = name;
    r = sasl_server_new("test", "localhost", NULL, NULL, NULL, NULL, 0, &conn);
    if (r != SASL_OK) {
        printf("FAIL: %s: sasl_server_new: %d\n", name ? name : "default", r);
        failures++;
        return;
    }

    /* An unknown password verifier is logged as an error. */
    last_priority = -1;
    sasl_checkpass(conn, "user", 4, "pass", 4);
    if (last_priority == -1) {
        skipped++;
    } else if ((last_priority & LOG_FACMASK) != want) {
        printf("FAIL: %s: facility %d, want %d\n", name ? name : "default",
               last_priority & LOG_FACMASK, want);
        failures++;
    } else {
        printf("PASS: %s\n", name ? name : "default");
    }
    sasl_dispose(&conn);
}

int main(void)
{
    int r;

    r = sasl_server_init(callbacks, "t_syslog");
    if (r != SASL_OK) {
        printf("FAIL: sasl_server_init: %d\n", r);
        return 1;
    }

    check(NULL, LOG_AUTH);
    check("local6", LOG_LOCAL6);
    check("MAIL", LOG_MAIL);
    check("no-such-facility", LOG_AUTH);

    sasl_server_done();
    if (failures) return 1;
    if (skipped) {
        printf("SKIP: the library's syslog calls can't be intercepted\n");
        return 77;
    }
    return 0;
}
#endif
