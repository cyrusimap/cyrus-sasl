.. saslman:: sasl_utf8verify(3)

.. _sasl-reference-manpages-library-sasl_utf8verify:


===================================================
**sasl_utf8verify** - Verify a string is valid utf8
===================================================

Synopsis
========

.. code-block:: C

    #include <sasl/saslutil.h>

    int sasl_utf8verify(const char *str,
                        unsigned len);

Description
===========

.. c:function:: int sasl_utf8verify(const char *str, unsigned len);

    Use the **sasl_utf8verify** interface to verify that the first
    `len` octets of `str` are valid UTF-8, as defined by :rfc:`3629`.
    `str` need not be NUL-terminated, and no octet after the first `len`
    is read.  If `len` is 0, the string is empty, and valid.

    Every US-ASCII octet is accepted, including NUL, carriage return and
    linefeed: a caller that must refuse them checks for them itself.

    These are rejected:

    * a sequence cut short by the end of the string, or with a
      continuation octet missing;
    * a continuation octet (``0x80``–``0xBF``) that doesn't follow a
      leading one;
    * an overlong form, such as ``0xC0 0x80`` for U+0000;
    * a UTF-16 surrogate, U+D800 to U+DFFF (as in CESU-8);
    * a value above U+10FFFF;
    * the octets ``0xF5``–``0xFF``, which include the obsolete five-
      and six-octet forms.

    Before SASL 2.2.0, the overlong forms, surrogates, values above
    U+10FFFF and the five- and six-octet forms were accepted, and a
    sequence cut short at the end of the string was read past its end.

    :param str: A string.

    :param len: The length of the string in octets.

Return Value
============

SASL functions should return SASL return codes.
See sasl.h for a complete list. :c:macro:`SASL_OK` indicates success.

Other return codes indicate errors and should be handled.

* :c:macro:`SASL_BADPROT`: The string isn't valid UTF-8.

See Also
========

:saslman:`sasl_errors(3)`
