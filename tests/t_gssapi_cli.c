/* Copyright (C) Simo Sorce <simo@redhat.com>
 * See COPYING file for License */

#include "t_common.h"

#include <stdlib.h>
#include <stdarg.h>
#include <ctype.h>
#include <string.h>

#ifdef HAVE_UNISTD_H
#include <unistd.h>
#endif

#include <arpa/inet.h>
#include <saslplug.h>
#include <saslutil.h>

const char *testpass = NULL;
const char *testhost = NULL;
const char *client_principal = NULL;
const char *target_principal = NULL;

static int setup_socket(void)
{
    struct sockaddr_in addr;
    int sock, ret;

    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) s_error("socket", 0, 0, errno);

    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr(test_addr());
    addr.sin_port = htons(9000);

    ret = connect(sock, (struct sockaddr *)&addr, sizeof(addr));
    if (ret != 0) s_error("connect", 0, 0, errno);

    return sock;
}

static int get_user(void *context __attribute__((unused)),
                  int id,
                  const char **result,
                  unsigned *len)
{
    const char *testuser = "test@host.realm.test";

    if (! result)
        return SASL_BADPARAM;

    switch (id) {
    case SASL_CB_USER:
    case SASL_CB_AUTHNAME:
        *result = testuser;
        break;
    default:
        return SASL_BADPARAM;
    }

    if (len) *len = strlen(*result);

    return SASL_OK;
}

static int get_opt(void *context __attribute__((unused)),
                   const char *plugin_name __attribute__((unused)),
                   const char *option,
                   const char **result,
                   unsigned *len)
{
    const char *value = NULL;

    if (!strcmp(option, "gssapi_client_principal"))
        value = client_principal;
    else if (!strcmp(option, "gssapi_target_principal"))
        value = target_principal;

    if (!value)
        return SASL_FAIL;

    *result = value;
    if (len) *len = strlen(value);

    return SASL_OK;
}

static int get_pass(sasl_conn_t *conn __attribute__((unused)),
          void *context __attribute__((unused)),
          int id,
          sasl_secret_t **psecret)
{
    size_t len;
    static sasl_secret_t *x;

    /* paranoia check */
    if (! conn || ! psecret || id != SASL_CB_PASS)
        return SASL_BADPARAM;

    len = strlen(testpass);

    x = (sasl_secret_t *) realloc(x, sizeof(sasl_secret_t) + len);

    if (!x) {
        return SASL_NOMEM;
    }

    x->len = len;
    strcpy((char *)x->data, testpass);

    *psecret = x;
    return SASL_OK;
}

int main(int argc, char *argv[])
{
    sasl_callback_t callbacks[5] = {};
    char buf[8192];
    const char *chosenmech;
    sasl_conn_t *conn;
    const char *data;
    unsigned int len;
    sasl_channel_binding_t cb = {0};
    char cb_buf[256];
    int sd;
    int c, r;
    const char *sasl_mech = "GSSAPI";
    int plain = 0;
    bool spnego = false;
    bool zeromaxssf = false;

    while ((c = getopt(argc, argv, "c:C:h:P:T:zN")) != EOF) {
        switch (c) {
        case 'c':
            parse_cb(&cb, cb_buf, 256, optarg);
            break;
        case 'C':
            client_principal = optarg;
            break;
	case 'h':
	    testhost = optarg;
	    break;
        case 'T':
            target_principal = optarg;
            break;
        case 'P':
            plain = 1;
            testpass = optarg;
            break;
        case 'z':
            zeromaxssf = true;
            break;
        case 'N':
            spnego = true;
            break;
        default:
            break;
        }
    }

    /* initialize the sasl library */
    callbacks[0].id = SASL_CB_GETPATH;
    callbacks[0].proc = (sasl_callback_ft)&getpath;
    callbacks[0].context = NULL;
    callbacks[1].id = SASL_CB_GETOPT;
    callbacks[1].proc = (sasl_callback_ft)&get_opt;
    callbacks[1].context = NULL;
    callbacks[2].id = SASL_CB_LIST_END;
    callbacks[2].proc = NULL;
    callbacks[2].context = NULL;
    callbacks[3].id = SASL_CB_LIST_END;
    callbacks[3].proc = NULL;
    callbacks[3].context = NULL;
    callbacks[4].id = SASL_CB_LIST_END;
    callbacks[4].proc = NULL;
    callbacks[4].context = NULL;

    if (plain) {
        sasl_mech = "PLAIN";

        callbacks[2].id = SASL_CB_AUTHNAME;
        callbacks[2].proc = (sasl_callback_ft)&get_user;

        callbacks[3].id = SASL_CB_PASS;
        callbacks[3].proc = (sasl_callback_ft)&get_pass;
    }

    r = sasl_client_init(callbacks);
    if (r != SASL_OK) exit(-1);

    r = sasl_client_new("test", testhost ? testhost : "host.realm.test", NULL, NULL, NULL, 0, &conn);
    if (r != SASL_OK) {
        saslerr(r, "allocating connection state");
        exit(-1);
    }

    if (cb.name) {
        const sasl_security_properties_t *cur = NULL;
        sasl_security_properties_t secprops;

        sasl_setprop(conn, SASL_CHANNEL_BINDING, &cb);

        /* GSSAPI and GSS-SPNEGO only use channel bindings when they're
         * explicitly allowed (see SASL_SEC_NONSTD_CBIND in sasl.h). */
        if (sasl_getprop(conn, SASL_SEC_PROPS, (const void **)&cur) == SASL_OK
            && cur) {
            secprops = *cur;
            secprops.security_flags |= SASL_SEC_NONSTD_CBIND;
            sasl_setprop(conn, SASL_SEC_PROPS, &secprops);
        }
    }

    if (spnego) {
        sasl_mech = "GSS-SPNEGO";
    }

    if (zeromaxssf) {
        /* set all security properties to 0 including maxssf */
        sasl_security_properties_t secprops = { 0 };
        sasl_setprop(conn, SASL_SEC_PROPS, &secprops);
    }

    r = sasl_client_start(conn, sasl_mech, NULL, &data, &len, &chosenmech);
    if (r != SASL_OK && r != SASL_CONTINUE) {
        saslerr(r, "starting SASL negotiation");
        printf("\n%s\n", sasl_errdetail(conn));
        exit(-1);
    }

    sd = setup_socket();

    while (r == SASL_CONTINUE) {
        send_string(sd, data, len);
        len = 8192;
        recv_string(sd, buf, &len, false);

        r = sasl_client_step(conn, buf, len, NULL, &data, &len);
        if (r != SASL_OK && r != SASL_CONTINUE) {
            saslerr(r, "performing SASL negotiation");
            printf("\n%s\n", sasl_errdetail(conn));
            exit(-1);
        }
    }

    if (r != SASL_OK) exit(-1);

    if (len > 0) {
        send_string(sd, data, len);
    }

    fprintf(stdout, "DONE\n");
    fflush(stdout);
    return 0;
}

