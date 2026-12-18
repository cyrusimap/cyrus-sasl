/* getline.c - portable implementation of getline()
 * Michael Osipov
 */
/* 
 * Copyright (c) 2026 Carnegie Mellon University.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer. 
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * 3. The name "Carnegie Mellon University" must not be used to
 *    endorse or promote products derived from this software without
 *    prior written permission. For permission or any other legal
 *    details, please contact  
 *      Carnegie Mellon University
 *      Center for Technology Transfer and Enterprise Creation
 *      4615 Forbes Avenue
 *      Suite 302
 *      Pittsburgh, PA  15213
 *      (412) 268-7393, fax: (412) 268-7395
 *      innovation@andrew.cmu.edu
 *
 * 4. Redistributions of any form whatsoever must retain the following
 *    acknowledgment:
 *    "This product includes software developed by Computing Services
 *     at Carnegie Mellon University (http://www.cmu.edu/computing/)."
 *
 * CARNEGIE MELLON UNIVERSITY DISCLAIMS ALL WARRANTIES WITH REGARD TO
 * THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS, IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
 * FOR ANY SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#include "config.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>

ssize_t
getline(char **lineptr, size_t *n, FILE *stream)
{
    size_t len = 0;
    int ch;

    if (lineptr == NULL || n == NULL || stream == NULL) {
        errno = EINVAL;
        return -1;
    }

    if (*lineptr == NULL || *n == 0) {
        char *new_line = realloc(*lineptr, 128);
        if (new_line == NULL)
            return -1;
        *lineptr = new_line;
        *n = 128;
    }

    while ((ch = fgetc(stream)) != EOF) {
        if (len == *n - 1) {
            size_t new_size;
            char *new_line;

            if (*n > (size_t)-1 / 2) {
                errno = ENOMEM;
                return -1;
            }

            new_size = *n * 2;
            new_line = realloc(*lineptr, new_size);
            if (new_line == NULL)
                return -1;

            *lineptr = new_line;
            *n = new_size;
        }

        (*lineptr)[len++] = (char)ch;
        if (ch == '\n')
            break;
    }

    if (ferror(stream)) {
        (*lineptr)[len] = '\0';
        return -1;
    }

    if (len == 0 && ch == EOF)
        return -1;

    (*lineptr)[len] = '\0';
    return (ssize_t)len;
}
