.. _faq-plaintext:

Why does Cyrus SASL store plaintext passwords in its databases?
---------------------------------------------------------------

By default, setting a password (with ``saslpasswd2`` or
``sasl_setpass()``) stores it in plaintext as ``userPassword``, because
PLAIN and SCRAM can both use it.

SCRAM doesn't need it.  With :option:`scram_secret_generate` set, SCRAM
also stores a salted, iterated secret (``authPassword``) and
authenticates with that.  To store no plaintext at all, set the option
for the program that sets passwords and pass ``-n`` to ``saslpasswd2``
(``SASL_SET_NOPLAIN`` for ``sasl_setpass()``).  Raise
:option:`scram_iteration_counter` to make stored secrets slower to
attack.

SCRAM's stored secret is still a password equivalent for the server:
anyone who steals it can pose as the server, though not log in as the
user.  Protect the database either way.

PLAIN checked against the database, and the ``auxprop`` password check,
need ``userPassword``.  A server that stores no plaintext must check
PLAIN passwords some other way, such as saslauthd.
