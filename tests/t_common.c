/* Copyright (C) Simo Sorce <simo@redhat.com>
 * See COPYING file for License */

#include <t_common.h>

#include <stdlib.h>

void s_error(const char *hdr, ssize_t ret, ssize_t len, int err)
{
    fprintf(stderr, "%s l:%ld/%ld [%d] %s",
            hdr, ret, len, err, strerror(err));
    exit(-1);
}

void send_string(int sd, const char *s, unsigned int l)
{
    ssize_t ret;
    unsigned int sent;

    ret = send(sd, &l, sizeof(l), 0);
    if (ret != sizeof(l)) s_error("send size", ret, sizeof(l), errno);

    /* send() may write less than asked: socket_wrapper, which the GSSAPI
     * tests use, writes at most 1500 bytes at a time. */
    for (sent = 0; sent < l; sent += ret) {
        ret = send(sd, s + sent, l - sent, 0);
        if (ret <= 0) s_error("send data", sent, l, errno);
    }
}

void recv_string(int sd, char *buf, unsigned int *buflen, bool allow_eof)
{
    unsigned int bufsize = *buflen;
    unsigned int l, got;
    ssize_t ret;

    *buflen = 0;

    ret = recv(sd, &l, sizeof(l), MSG_WAITALL);
    if (allow_eof && ret == 0) return;
    if (ret != sizeof(l)) s_error("recv size", ret, sizeof(l), errno);

    if (l == 0) return;

    if (bufsize < l) s_error("recv len", l, bufsize, E2BIG);

    /* Like send(), recv() may return less than asked, even with
     * MSG_WAITALL under socket_wrapper. */
    for (got = 0; got < l; got += ret) {
        ret = recv(sd, buf + got, l - got, MSG_WAITALL);
        if (ret <= 0) s_error("recv data", got, l, errno);
    }

    *buflen = l;
}

void saslerr(int why, const char *what)
{
    fprintf(stderr, "%s: %s", what, sasl_errstring(why, NULL, NULL));
}

int getpath(void *context __attribute__((unused)), const char **path)
{
    if (! path) {
        return SASL_BADPARAM;
    }

    *path = PLUGINDIR;
    return SASL_OK;
}

void parse_cb(sasl_channel_binding_t *cb, char *buf, unsigned max, char *in)
{
    unsigned len;
    int r;

    r = sasl_decode64(in, strlen(in), buf, max, &len);
    if (r != SASL_OK) {
        saslerr(r, "failed to parse channel bindings");
        exit(-1);
    }
    cb->name = "TEST BINDINGS";
    cb->critical = 0;
    cb->data = (unsigned char *)buf;
    cb->len = len;
}

/* The address the GSSAPI test client and server use.  Under
 * socket_wrapper it's the fake interface 127.0.0.9 (runtests.py's hosts
 * file and KDC use it).  Without the wrappers, T_ADDR overrides it:
 * only Linux answers on all of 127.0.0.0/8. */
const char *test_addr(void)
{
    const char *addr = getenv("T_ADDR");

    return addr && *addr ? addr : "127.0.0.9";
}
