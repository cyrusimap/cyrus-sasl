==============================
Cyrus SASL 2.2.x Release Notes
==============================

New in 2.2.0
------------

2.2.0 removes mechanisms, interfaces and build options that 2.1.28
still had.  Read *Incompatible changes* before upgrading.

Programs and plugins built against 2.1.28 keep working: the library is
still ``libsasl2.so.3``, and plugins built for 2.1.28 still load, though
the library skips any removed mechanism they offer.

Incompatible changes
~~~~~~~~~~~~~~~~~~~~

* Mechanisms removed:

  - CRAM-MD5 (#787) and DIGEST-MD5: use SCRAM-SHA-256.
  - LOGIN (#791): use PLAIN over TLS.
  - NTLM (#708), KERBEROS_V4 (#717), OTP, SRP and PASSDSS.
  - SECURID, which was never finished.
  - SCRAM-SHA-224, which isn't registered with IANA.

  A ``mech_list`` that names only removed mechanisms leaves none to
  offer.  A 2.1.28 plugin for CRAM-MD5 or DIGEST-MD5 left in the plugin
  directory is skipped, with a warning in the log.

* OPAQUE, new since 2.1.28, is built only with ``--with-opaque``.

* Interfaces removed:

  - The ``md5.h``, ``hmac-md5.h`` and ``md5global.h`` headers, and the
    ``_sasl_MD5*`` and ``_sasl_hmac_md5*`` functions.
  - The MD5 and HMAC-MD5 members of ``sasl_utils_t``.  Their slots are
    kept, so the members after them haven't moved.
  - About 70 internal functions that the library exported by accident.
    It now exports only its API, with symbol versions.

* ``CMU_SASL2_REQUIRE_VER`` in ``m4/sasl2.m4`` compared each part of the
  version separately, so it rejects 2.2.0 when asked for 2.1.7 or
  later.  It's fixed here; applications with their own copy of the
  macro, Cyrus IMAP among them, need the same fix to build against
  2.2.0.

* Removed from the build:

  - The Berkeley DB backend for sasldb (#718): use LMDB or GDBM.
  - ``dbconverter-2``.
  - The Java bindings.
  - libdes, and OpenSSL older than 0.9.7.

New features
~~~~~~~~~~~~

* SCRAM:

  - Usernames and passwords are prepared with SASLprep (RFC 4013), as
    the ``saslprep`` option chooses (also used by PLAIN).
  - ``SASL_CB_CRYPTO`` lets an application supply the hash, HMAC and
    PBKDF2 functions, and Windows builds can use CNG instead of OpenSSL.
  - Server-final messages with extensions are accepted.

* Channel binding:

  - ``SASL_CB_SERVER_CHANNEL_BINDING`` lets a server choose the channel
    binding per mechanism.
  - Clients and servers detect a channel-binding downgrade and honor
    the -PLUS mechanisms.

* GSSAPI:

  - Credential cache and delegation options for the gssapi plugin,
    including ``gss_acquire_cred_from()`` support.
  - GSS-SPNEGO honors ``min_ssf``, ``max_ssf`` and ``maxbufsize``.

* OPAQUE mechanism (with ``--with-opaque``).

* saslauthd:

  - ``-f`` runs it in the foreground.
  - auth_krb5 can use an explicit server name and can uppercase realms.
  - rimap starts when DNS isn't answering yet, and looks the server up
    again when a request comes in (#493).
  - Requests may be up to 1024 bytes per field (#870).
  - ``testsaslauthd`` prompts for the password when ``-p`` is missing
    (#177).

* The SQL plugin can reach MySQL over a Unix socket: an
  ``sql_hostnames`` entry that starts with ``/`` is the socket (#884).

* At ``log_level`` 5, ``sasl_client_start()`` logs why it skipped each
  mechanism (#872).

* ``sasl_server_init()`` and ``sasl_client_init()`` are safe to call
  from several threads, and alongside ``sasl_done()``.

Security fixes
~~~~~~~~~~~~~~

* ``sasl_rand()`` takes its output from the operating system's secure
  random generator.
* SCRAM:

  - A one-byte over-read in the server's parser of the client's first
    message (#888).
  - Strict parsing of iteration counts, nonces, authorization IDs and
    channel-binding names.
  - The client rejects a low iteration count (#811).
  - StoredKey and ServerSignature are compared in constant time.

* ``sasl_seterror()`` and ``_sasl_log()`` crashed on ``%.*s`` and other
  conversions their format parsers didn't know, and the pwcheck
  daemon's reply was used as a format string (#889).
* GSSAPI and GS2:

  - GSSAPI accepts only Kerberos V5.
  - Security-layer negotiation follows RFC 4752's buffer-size rules.
  - GS2 validates its header strictly.

* EXTERNAL rejects an authorization ID with a NUL or invalid UTF-8.
* PLAIN rejects an empty password.
* saslauthd:

  - The LDAP backend's ``fastbind`` accepted an old password after a
    change, and any cached password while the server was down (#550).
  - Accounts with an empty password hash are refused (#352).
  - The credential cache uses HMAC-SHA256 and constant-time
    comparison.

* ``sasl_setpass()`` handed the store every property the connection had
  looked up, and sasldb deleted the ones without a value (#295).
* ``checkpw``: the password is erased on every exit, and compared in
  constant time (#982).

Other fixes
~~~~~~~~~~~

* lib:

  - ``sasl_server_new()`` and ``sasl_client_new()`` free everything
    when they fail (#900).
  - ``sasl_done()`` without an init no longer crashes.
  - ``pluginviewer`` crashed on a plugin directory with a nameless
    auxprop plugin (#879).

* plugins:

  - Many GSSAPI and GS2 fixes, including leaks and the security
    layer.
  - LMDB: stale reader slots are reclaimed.

* saslauthd:

  - Malformed HTTP responses are rejected.
  - The HTTP form backend no longer cuts long requests short.
  - Log messages name their function again (#571).

Build and platforms
~~~~~~~~~~~~~~~~~~~

* Plugins built into ``libsasl2.a`` register, also with ``--with-pic``
  (#895).
* A shared ``libsasl2.la`` no longer lists the plugins' libraries
  (#206), and ``libsasl2.pc`` lists them for ``pkg-config --static``.
* Static MIT Kerberos libraries are linked with ``libkrb5support``
  (#814).
* ``configure`` takes MySQL's flags from ``mysql_config`` (#388, #149),
  and its help shows ``--disable-`` for options on by default (#483).
* GNU make is no longer required.
* GCC 15 and C23 are supported.
* Windows: the MSVC and MinGW builds work again.
* CI runs on Linux, macOS, FreeBSD and Windows, with sanitizers, a
  wire-level conformance suite and interoperability tests.

Documentation
~~~~~~~~~~~~~

* The FAQ on plaintext passwords no longer says SCRAM needs them, and
  ``scram_secret_generate`` and ``scram_iteration_counter`` are
  documented (#863).
* Release notes are dated (#825), and the installation guide names the
  keys that sign releases (#710).
* Channel binding is explained.
* Mechanism links are fixed (#788), and the docs name
  ``SASL_PLUGINDIR`` and ``SASL_CONFDIR``, which the library reads,
  instead of ``SASL_PATH`` (#852).
* Cyrus SASL has its own support page and bylaws.
