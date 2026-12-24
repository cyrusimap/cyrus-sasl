/* sasl_utf8verify() bounds and RFC 3629 encoding tests.
 * Distributed under the terms in COPYING.
 */

#include "config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <sasl.h>
#include <saslutil.h>

static const struct test_case {
    const char *name;
    const char *bytes;
    unsigned len;
    int expected;
} cases[] = {
#define VALID(name, bytes) { name, bytes, sizeof(bytes) - 1, SASL_OK }
#define INVALID(name, bytes) { name, bytes, sizeof(bytes) - 1, SASL_BADPROT }
    VALID("empty", ""),
    VALID("ASCII", "hello"),
    /* Keep existing ASCII handling; EXTERNAL rejects NUL separately. */
    VALID("ASCII controls", "\0\r\n\x7f"),
    VALID("U+0080", "\xc2\x80"),
    VALID("U+07FF", "\xdf\xbf"),
    VALID("U+0800", "\xe0\xa0\x80"),
    VALID("U+D7FF", "\xed\x9f\xbf"),
    VALID("U+E000", "\xee\x80\x80"),
    VALID("U+FFFF", "\xef\xbf\xbf"),
    VALID("U+10000", "\xf0\x90\x80\x80"),
    VALID("U+10FFFF", "\xf4\x8f\xbf\xbf"),
    VALID("mixed", "a\xc2\x80\xe2\x82\xac\xf0\x9f\x98\x80z"),
    INVALID("truncated two-byte sequence", "\xc2"),
    INVALID("truncated three-byte sequence, one byte", "\xe2"),
    INVALID("truncated three-byte sequence, two bytes", "\xe2\x82"),
    INVALID("truncated four-byte sequence, one byte", "\xf0"),
    INVALID("truncated four-byte sequence, two bytes", "\xf0\x9f"),
    INVALID("truncated four-byte sequence, three bytes", "\xf0\x9f\x98"),
    INVALID("truncated sequence after ASCII", "abc\xe2\x82"),
    INVALID("stray continuation, low", "\x80"),
    INVALID("stray continuation, high", "\xbf"),
    INVALID("invalid first continuation", "\xe2\x41\xac"),
    INVALID("invalid last continuation", "\xf0\x9f\x98\x41"),
    INVALID("overlong two-byte NUL", "\xc0\x80"),
    INVALID("overlong two-byte ASCII", "\xc1\xbf"),
    INVALID("overlong three-byte NUL", "\xe0\x80\x80"),
    INVALID("overlong three-byte boundary", "\xe0\x9f\xbf"),
    INVALID("overlong four-byte NUL", "\xf0\x80\x80\x80"),
    INVALID("overlong four-byte boundary", "\xf0\x8f\xbf\xbf"),
    INVALID("U+D800 surrogate", "\xed\xa0\x80"),
    INVALID("U+DFFF surrogate", "\xed\xbf\xbf"),
    INVALID("U+110000", "\xf4\x90\x80\x80"),
    INVALID("invalid four-byte lead", "\xf5\x80\x80\x80"),
    INVALID("five-byte sequence", "\xf8\x88\x80\x80\x80"),
    INVALID("six-byte sequence", "\xfc\x84\x80\x80\x80\x80"),
    INVALID("invalid lead FE", "\xfe"),
    INVALID("invalid lead FF", "\xff"),
    /* Ignore bytes outside the explicitly supplied length. */
    { "ASCII prefix", "a\xff", 1, SASL_OK },
    { "complete UTF-8 prefix", "\xc2\x80\xff", 2, SASL_OK },
    { "truncated prefix with continuation outside len", "\xc2\x80", 1,
      SASL_BADPROT }
};

int main(void)
{
    unsigned i;
    int failures = 0;

    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        const struct test_case *t = &cases[i];
        /* No trailing NUL or padding: sanitizers catch reads past len. */
        char *input = malloc(t->len ? t->len : 1);
        int result;

        if (!input) {
            fprintf(stderr, "Unable to allocate test input\n");
            return 1;
        }
        memcpy(input, t->bytes, t->len);
        result = sasl_utf8verify(input, t->len);
        free(input);

        if (result != t->expected) {
            fprintf(stderr, "FAIL: %s: got %d, expected %d\n",
                    t->name, result, t->expected);
            failures++;
        }
    }

    return failures ? 1 : 0;
}
