/* The mechanism list file named by the plugin_list option.
 *
 * Each line is "plugin-file mech_name max_ssf *(security_flag)".  The
 * library must read a line that ends in white space, a blank line, and a
 * last line without a newline, as well as a plain one.  It used to loop
 * forever on each of them, so an alarm ends the test with a failure.
 *
 * The option is read by the shared library only.  Where the library
 * never asks for it, the test is skipped.
 *
 * A line with a plugin file but no mechanism name is skipped: it must not
 * add a mechanism with an empty name.
 *
 * The library reads a line into a buffer of 1024 bytes.  A longer line is
 * skipped whole; read in parts, it gave an entry without its last fields
 * and a second entry made of them.  A line of exactly 1023 characters
 * still fits.
 *
 * Usage: t_mechlist [trailing|blank|noeol|unknown|noname|toolong|fits|all]
 * (a single process does one case: the mechanism list of the library is
 * left in place at the end, not freed).  With no argument, as in
 * "make check", every case runs, each in a child process of its own.
 *
 * Exit status: 0 on success, 1 on failure, 77 when skipped.
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sasl.h>
#include <saslplug.h>

#ifdef _WIN32
int main(void)
{
    printf("SKIP: no alarm()\n");
    return 77;
}
#else

#include <signal.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>

#define LISTFILE "t_mechlist.list"

struct testcase {
    const char *name;
    const char *text;           /* the file starts with this, */
    size_t pad;                 /* then this many spaces, */
    const char *tail;           /* then this, if not NULL */
    const char *mechs[3];       /* what the library must list, besides EXTERNAL */
};

static const struct testcase cases[] = {
    { "trailing",
      "one.so TEST-ONE 56 noplaintext \n"
      "two.so TEST-TWO 0 noplaintext noanonymous\t \n", 0, NULL,
      { "TEST-ONE", "TEST-TWO", NULL } },
    { "blank",
      "one.so TEST-ONE 56\n"
      "\n"
      "  \t \n"
      "two.so TEST-TWO 0 noplaintext\n", 0, NULL,
      { "TEST-ONE", "TEST-TWO", NULL } },
    { "noeol",
      "one.so TEST-ONE 56 noplaintext\n"
      "two.so TEST-TWO 0 noplaintext noanonymous", 0, NULL,
      { "TEST-ONE", "TEST-TWO", NULL } },
    { "unknown",
      "one.so TEST-ONE 56 bogus noplaintext\n", 0, NULL,
      { "TEST-ONE", NULL, NULL } },
    { "noname",
      "one.so\n"
      "two.so \t\n"
      "three.so TEST-THREE 112 noplaintext\n", 0, NULL,
      { "TEST-THREE", NULL, NULL } },
    /* 18 + 1100 + 24 = 1142 characters: read in parts, this listed
       TEST-ONE and a mechanism named "noanonymous" */
    { "toolong",
      "one.so TEST-ONE 56", 1100, " noplaintext noanonymous\n"
      "two.so TEST-TWO 0 noplaintext\n",
      { "TEST-TWO", NULL, NULL } },
    /* 18 + 993 + 12 = 1023 characters */
    { "fits",
      "one.so TEST-ONE 56", 993, " noplaintext\n"
      "two.so TEST-TWO 0 noplaintext\n",
      { "TEST-ONE", "TEST-TWO", NULL } },
    { "all",
      "one.so TEST-ONE 56 noplaintext \n"
      "\n"
      "two.so TEST-TWO 0 noplaintext\n"
      "  \n"
      "three.so TEST-THREE 112 noplaintext noanonymous", 0, NULL,
      { "TEST-ONE", "TEST-TWO", "TEST-THREE" } },
};

static int plugin_list_asked = 0;

static int t_getopt(void *context __attribute__((unused)),
                    const char *plugin_name __attribute__((unused)),
                    const char *option,
                    const char **result, unsigned *len)
{
    if (!strcmp(option, "plugin_list")) {
        plugin_list_asked = 1;
        *result = LISTFILE;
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
    { SASL_CB_GETPATH, SASL_CB_PROC(&t_getpath), NULL },
    { SASL_CB_GETOPT, SASL_CB_PROC(&t_getopt), NULL },
    { SASL_CB_LIST_END, NULL, NULL }
};

static void on_alarm(int sig __attribute__((unused)))
{
    static const char msg[] = "FAIL: sasl_server_init does not return\n";

    if (write(STDOUT_FILENO, msg, sizeof(msg) - 1) < 0) _exit(1);
    _exit(1);
}

static int listed(const char *mech)
{
    const char **list = sasl_global_listmech();
    int i;

    for (i = 0; list && list[i]; i++) {
        if (!strcmp(list[i], mech)) return 1;
    }
    return 0;
}

/* 1 if the file of the case is written */
static int write_list(const struct testcase *tc)
{
    FILE *f = fopen(LISTFILE, "wb");
    size_t i;
    int ok;

    if (!f) return 0;
    ok = fputs(tc->text, f) != EOF;
    for (i = 0; ok && i < tc->pad; i++) ok = fputc(' ', f) != EOF;
    if (ok && tc->tail) ok = fputs(tc->tail, f) != EOF;
    if (fclose(f) == EOF) ok = 0;
    return ok;
}

static int run(const struct testcase *tc)
{
    int expected = 0, count = 0, failed = 0, r, i;
    const char **list;

    if (!write_list(tc)) {
        printf("FAIL: %s: can't write %s\n", tc->name, LISTFILE);
        return 1;
    }

    /* The old code never returns from here for most of these files. */
    signal(SIGALRM, on_alarm);
    alarm(20);
    r = sasl_server_init(callbacks, "t_mechlist");
    alarm(0);
    remove(LISTFILE);
    if (r != SASL_OK) {
        printf("FAIL: %s: sasl_server_init: %s\n", tc->name,
               sasl_errstring(r, NULL, NULL));
        return 1;
    }
    if (!plugin_list_asked) {
        printf("SKIP: the library does not read plugin_list\n");
        return 77;
    }

    for (i = 0; i < 3 && tc->mechs[i]; i++) {
        expected++;
        if (!listed(tc->mechs[i])) {
            printf("FAIL: %s: %s is not listed\n", tc->name, tc->mechs[i]);
            failed = 1;
        }
    }
    /* EXTERNAL is always there */
    list = sasl_global_listmech();
    while (list && list[count]) {
        if (list[count][0] == '\0') {
            printf("FAIL: %s: a mechanism with an empty name is listed\n",
                   tc->name);
            failed = 1;
        }
        count++;
    }
    if (count != expected + 1) {
        printf("FAIL: %s: %d mechanisms listed, want %d\n", tc->name, count,
               expected + 1);
        failed = 1;
    }
    if (!failed) printf("PASS: %s\n", tc->name);
    return failed;
}

/* Every case, each in a child process: 1 if one fails, 77 if all skip */
static int run_all(void)
{
    size_t i, n = sizeof(cases) / sizeof(cases[0]);
    int failed = 0, skipped = 0, status, r;
    pid_t pid;

    for (i = 0; i < n; i++) {
        fflush(stdout);
        pid = fork();
        if (pid < 0) {
            printf("FAIL: %s: fork failed\n", cases[i].name);
            return 1;
        }
        if (pid == 0) {
            r = run(&cases[i]);
            fflush(stdout);
            _exit(r);
        }
        if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
            printf("FAIL: %s: the test process did not exit\n", cases[i].name);
            failed = 1;
        } else if (WEXITSTATUS(status) == 77) {
            skipped++;
        } else if (WEXITSTATUS(status) != 0) {
            failed = 1;
        }
    }
    if (failed) return 1;
    return skipped == (int) n ? 77 : 0;
}

int main(int argc, char **argv)
{
    const char *name;
    size_t i;

    if (argc < 2) return run_all();
    name = argv[1];
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        if (!strcmp(cases[i].name, name)) return run(&cases[i]);
    }
    printf("FAIL: no case named %s\n", name);
    return 1;
}
#endif
