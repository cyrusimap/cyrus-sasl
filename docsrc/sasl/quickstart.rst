.. _quickstart:

Quickstart guide
================

This document offers a general overview of the Cyrus SASL library.
The Cyrus SASL Libray provides applications with an implementation
of the Simple Authentication and Security Layer (RFC2222), and
several authentication mechanisms.  Users interested in the "big picture"
of what is provided by the library should read about
:ref:`Cyrus SASL Components <components>`.

Features
--------

The following :ref:`authentication_mechanisms` are included in
this distribution:

*  ANONYMOUS
*  EXTERNAL
*  GSSAPI (MIT Kerberos 5, Heimdal Kerberos 5 or CyberSafe)
*  PLAIN
*  SCRAM (requires OpenSSL libcrypto)


The library also supports storing user secrets in either a hash
database (e.g. lmdb, gdbm, ndbm), LDAP, or in a SQL database
(MySQL, Postgres).


Additionally, mechanisms such as PLAIN
(where the plaintext password is directly supplied by the client)
can perform direct password verification via the saslauthd daemon.  This
allows the use of LDAP, PAM, and a variety of other password verification
routines.

The sample directory in the code contains two programs which provide a reference
for using the library, as well as making it easy to test a mechanism
on the command line.  See
the :ref:`Application Programmer's Guide <programming>` for more information.

This library is believed to be thread safe **if**:

*  you supply mutex functions (see sasl_set_mutex())
*  you make no libsasl calls until sasl_client/server_init() completes
*  no libsasl calls are made after sasl_done() is begun
*  when using GSSAPI, you use a thread-safe GSS / Kerberos 5 library.


Typical Installation
--------------------

If you are upgrading from Cyrus SASLv1, please see :ref:`upgrade guide <upgrading-v1-v2>`.

Please see the :ref:`installation guide <installation>` for instructions
on how to install this package.

The library loads plugins from the directory given to ``configure``
with ``--with-plugindir``, ``$libdir/sasl2`` by default.
``SASL_PLUGINDIR`` in the environment overrides it, except in setuid
and setgid programs.

Looking to :ref:`Install on macOS? <install-macos>`

Looking to :ref:`Install on Windows? <install-windows>`

Configuration
-------------

There are two main ways to configure the SASL library for a given
application.  The first (and typically easiest) is to make use
of the application's configuration files.  Provided the application supports it
(via the ``SASL_CB_GETOPT`` callback), please refer to the documentation
for how to supply :ref:`SASL options <options>`.

Otherwise, Cyrus SASL reads ``Appname.conf`` from its config
directory, where Appname is the name the application passes to
``sasl_server_init()`` (Sendmail uses "Sendmail").  The config
directory is set with ``--with-configdir``, and defaults to the plugin
directory, then ``$sysconfdir/sasl2``.

Configuration using the application's configuration files (via
the ``getopt`` callback) will override those supplied by
the SASL configuration files.

For a detailed guide on configuring libsasl, please look at the
:ref:`Sysadmin guide <sysadmin>` and the information on :ref:`options <options>`.
