.. _authentication_mechanisms:

=========================
Authentication Mechanisms
=========================

Mechanisms
==========

.. _MECH-ANONYMOUS:

ANONYMOUS
---------

This mechanism does not require the client to authenticate or provide any information.

Defined in :rfc:`4505`

The client may send optional trace information, which the server can log.
The Cyrus SASL client sends whatever the application supplies through the
``SASL_CB_USER`` callback, unchanged, and nothing if it supplies none. :rfc:`4505`
asks that an email address or anything else identifying the user only be sent
with the user's permission.

**ANONYMOUS is enabled whenever its plugin is installed.** :rfc:`4505` says it
should be disabled by default, since it lets anyone log in. To turn it off:

* in the application, set ``SASL_SEC_NOANONYMOUS`` in the security properties
  (``sasl_setprop()`` with ``SASL_SEC_PROPS``);
* in the configuration, list the mechanisms you want in :option:`mech_list`,
  leaving out ANONYMOUS; or
* don't install the ANONYMOUS plugin (``libanonymous``).

.. _MECH-EXTERNAL:

EXTERNAL
--------

EXTERNAL is a SASL Mechanism that allows a client to request the server to use credentials established by means external to the mechanism to authenticate the client.

SASL EXTERNAL means may be, for instance, IP Security (:rfc:`4301`) or TLS services.
In absence of a prior agreement between the client and the server, the client cannot make any assumption as to what SASL EXTERNAL means the server has used to obtain the client's credentials, nor make an assumption as to the form of credentials.
For example, the client cannot assume that the server will use the credentials the client has established via TLS.

.. note::
   The server will not offer EXTERNAL unless other credentials are already available in the session, such as a client certificate used in establishing a TLS connection.

.. _MECH-GS2:

GS2
-----

Generic Security Service Application Program Interface (GSS-API).
The GS2 mechanism family offers a number of improvements over the previous :ref:`GSSAPI` mechanism.

Defined in :rfc:`5801`

.. _MECH-GSSAPI:

GSSAPI
------

Not sure how to get GSSAPI going? Check out our :ref:`GSSAPI configuration guide <gssapi>`.

.. todo::
   Content needed here


.. _MECH-GSS-SPNEGO:

GSS-SPNEGO
----------

This is a Microsoft specific customization of GSSAPI.

Described in the `Microsoft documentation <https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/e1cbe214-d73b-4c58-aad2-bee399ccdfb8>`_ and :rfc:`4178`


.. _MECH-OAUTHBEARER:

OAUTHBEARER
-----------

Defined in :rfc:`7628`

The client sends an OAuth 2.0 bearer token, as PLAIN sends a password.
Offer it only over TLS.

The client takes the token from the ``SASL_CB_BEARER_TOKEN``
callback, a :saslman:`sasl_getsecret_t(3)`, and doesn't choose
OAUTHBEARER unless the application offers it.  So an application can
offer a password (``SASL_CB_PASS``) and a token at once, and each
mechanism gets the right one.  An application that names OAUTHBEARER
alone in :saslman:`sasl_client_start(3)`, such as a client given the
mechanism to use on its command line, but has no token callback, sends
its password as the token: whoever chose the mechanism gave a token
where the application asks for a password.  The server hands it to the
application's ``SASL_CB_SERVER_BEARER`` callback (see
:saslman:`sasl_server_bearer_t(3)`), and doesn't offer OAUTHBEARER
without one.  When the token is rejected, the client
is sent the error, and the ``oauthbearer_openid_configuration`` option
if set.

.. _MECH-XOAUTH2:

XOAUTH2
-------

Google's older form of OAUTHBEARER, which Gmail and Microsoft 365
accept.  It isn't an IETF standard; use OAUTHBEARER where you can.

Defined by Google's `OAuth 2.0 Mechanism
<https://developers.google.com/gmail/imap/xoauth2-protocol>`_ page.

The client sends ``user=`` and the token, with no authorization
identity, host or port.  It works like OAUTHBEARER, with the same
callbacks: the server passes the ``user=`` name to the callback as the
authzid, and the token's user must match it.  A rejected token gets an
HTTP status code (400, 401 or 403) instead of an error code, and no
``openid-configuration``.  Offer it only over TLS.

.. _MECH-PLAIN:

PLAIN
-----

Defined in :rfc:`4616`

This is the simplest mechanism.
The users authentication details are transmitted in plain text.
This mechanism should not be provided unless an encrypted link is in use - typically after TLS has been negotiated.

.. _MECH-SCRAM:

SCRAM
-----

Salted Challenge Response Authentication Mechanism (SCRAM) is a family of modern, password-based challenge–response authentication mechanisms providing authentication of a user to a server.

Defined in :rfc:`5802`

  * SCRAM-SHA-1(-PLUS)
  * SCRAM-SHA-256(-PLUS) (:rfc:`7677`)
  * SCRAM-SHA-384(-PLUS)
  * SCRAM-SHA-512(-PLUS)

Only SCRAM-SHA-1 and SCRAM-SHA-256 (and their -PLUS forms) are registered
with IANA, which :rfc:`5802` requires of each SCRAM mechanism.
SCRAM-SHA-384 and SCRAM-SHA-512 follow the same construction and are
offered for interoperability with other implementations that support them,
but they aren't registered and have no GSS-API OID.

Non-SASL Authentication
-----------------------

.. todo::
   Content needed here

----

Summary
=======

This table shows what security flags and features are supported by each
of the mechanisms provided by the Cyrus SASL Library.

+-------------+---------+----------------------------------------------------------------+-----------------------------------------------------------+
|             | MAX SSF | SECURITY PROPERTIES                                            | FEATURES                                                  |
+-------------+         +---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
|             |         | NOPLAIN | NOACTIVE | NODICT | FORWARD | NOANON | CRED | MUTUAL | CLT FIRST | SRV FIRST    | SRV LAST | PROXY | BIND | HTTP |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| ANONYMOUS   | 0       | X       |          |        |         |        |      |        | X         |              |          |       |      |      |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| EXTERNAL    | 0       | X       |          | X      |         | X      |      |        | X         |              |          | X     |      |      |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| GS2         | 0       | X       | X        |        |         | X      |      | X      | X         |              | X        | X     | X    |      |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| GSSAPI      | 256     | X       | X        |        |         | X      | X    | X      | X         |              |          | X     |      |      |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| GSS-SPNEGO  | 256     | X       | X        |        |         | X      | X    | X      | X         |              |          |       |      | X    |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| OAUTHBEARER | 0       |         |          |        |         | X      | X    |        | X         |              |          | X     |      |      |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| PLAIN       | 0       |         |          |        |         | X      | X    |        | X         |              |          | X     |      |      |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| SCRAM       | 0       | X       | X        |        |         | X      |      | X      | X         |              | X        | X     | X    | X    |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+
| XOAUTH2     | 0       |         |          |        |         | X      | X    |        | X         |              |          |       |      |      |
+-------------+---------+---------+----------+--------+---------+--------+------+--------+-----------+--------------+----------+-------+------+------+

..  Helpfully generated  from https://www.tablesgenerator.com/text_tables

Understanding this table:

Security Properties:

* **MAX SSF** - The maximum Security Strength Factor supported by the mechanism (roughly the number of bits of encryption provided, but may have other meanings, for example an SSF of 1 indicates integrity protection only, no encryption).
* **NOPLAIN** - Mechanism is not susceptible to simple passive (eavesdropping) attack.
* **NOACTIVE** - Protection from active (non-dictionary) attacks during authentication exchange. (Implies MUTUAL).
* **NODICT** - Not susceptible to passive dictionary attack.
* **NOFORWARD** - Breaking one session won't help break the next.
* **NOANON** - Don't permit anonymous logins.
* **CRED** - Mechanism can pass client credentials.
* **MUTUAL** - Supports mutual authentication (authenticates the server to the client)

Features:

* **CLTFIRST** - The client should send first in this mechanism.
* **SRVFIRST** - The server must send first in this mechanism.
* **SRVLAST** - This mechanism supports server-send-last configurations.
* **PROXY** - This mechanism supports proxy authentication.
* **BIND** - This mechanism supports channel binding.
* **HTTP** - This mechanism has a profile for HTTP.

.. toctree::
    :hidden:

    gssapi
