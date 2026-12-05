/* sasl_seterror() formatting test.
 *
 * sasl_seterror() (and _sasl_log(), which shares its formatter) take
 * printf's conversions plus %m (an errno argument) and %z (a SASL code).
 * Each case formats one message and compares what the logging callback
 * receives.  Run under --enable-sanitizers, AddressSanitizer reports any
 * conversion that reads the wrong argument.
 *
 * Exit status: 0 on success, 1 on failure.
 */

#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

static int failures = 0;
static char logged[1024];

static int t_log(void *context __attribute__((unused)),
                 int level __attribute__((unused)),
                 const char *message)
{
    snprintf(logged, sizeof(logged), "%s", message);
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
    { SASL_CB_LOG, (sasl_callback_ft) &t_log, NULL },
    { SASL_CB_GETPATH, (sasl_callback_ft) &t_getpath, NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

static void check(const char *what, const char *want)
{
    if (strcmp(logged, want) != 0) {
        printf("FAIL: %s: got \"%s\", want \"%s\"\n", what, logged, want);
        failures++;
    } else {
        printf("PASS: %s\n", what);
    }
    logged[0] = '\0';
}

int main(void)
{
    sasl_conn_t *conn = NULL;
    char want[256];
    int r;

    r = sasl_server_init(callbacks, "t_format");
    if (r != SASL_OK) {
        printf("FAIL: sasl_server_init: %d\n", r);
        return 1;
    }
    r = sasl_server_new("test", "localhost", NULL, NULL, NULL, NULL, 0, &conn);
    if (r != SASL_OK) {
        printf("FAIL: sasl_server_new: %d\n", r);
        return 1;
    }

    /* #889: the precision came off the argument list as the string */
    sasl_seterror(conn, 0, "[%.*s]", 3, "abcdef");
    check("%.*s", "[abc]");

    sasl_seterror(conn, 0, "[%*s|%-*s]", 4, "ab", 3, "c");
    check("%*s and %-*s", "[  ab|c  ]");

    /* #889: a message from outside, passed as an argument */
    sasl_seterror(conn, 0, "%s", "50% done %n %s %.*s");
    check("%s with conversions in the argument", "50% done %n %s %.*s");

    sasl_seterror(conn, 0, "%u users", 7u);
    check("%u", "7 users");

    sasl_seterror(conn, 0, "%d %5d %-3d| %05d %+d", -1, 42, 7, 9, 3);
    check("%d with flags and widths", "-1    42 7  | 00009 +3");

    sasl_seterror(conn, 0, "%x %X %#o %c", 255u, 255u, 8u, 'q');
    check("%x %X %#o %c", "ff FF 010 q");

    sasl_seterror(conn, 0, "%ld %lu %lld %zu %hd",
                  -5L, 6UL, -7LL, (size_t) 8, (short) 9);
    check("length modifiers", "-5 6 -7 8 9");

    sasl_seterror(conn, 0, "%s", (char *) NULL);
    check("NULL %s", "(null)");

    snprintf(want, sizeof(want), "open: %s", strerror(ENOENT));
    sasl_seterror(conn, 0, "open: %m", ENOENT);
    check("%m", want);

    /* sasl_seterror() reports SASL_NOUSER as SASL_BADAUTH */
    snprintf(want, sizeof(want), "%s; %s",
             sasl_errstring(SASL_NOMECH, NULL, NULL),
             sasl_errstring(SASL_BADAUTH, NULL, NULL));
    sasl_seterror(conn, 0, "%z; %z", SASL_NOMECH, SASL_NOUSER);
    check("%z", want);

    sasl_seterror(conn, 0, "%z %zu", SASL_NOMECH, (size_t) 5);
    snprintf(want, sizeof(want), "%s 5", sasl_errstring(SASL_NOMECH, NULL, NULL));
    check("%z next to %zu", want);

    /* Unknown conversions are copied out and take no argument */
    sasl_seterror(conn, 0, "%y %n %lc [%s] 100%", "x");
    check("unknown conversions", "%y %n %lc [x] 100%");

    sasl_seterror(conn, 0, "%%");
    check("%%", "%");

    sasl_seterror(conn, 0, "%s", "");
    check("empty message", "");

    sasl_dispose(&conn);
    sasl_server_done();

    return failures ? 1 : 0;
}
