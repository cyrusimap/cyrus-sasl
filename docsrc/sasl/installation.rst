.. _installation:

============
Installation
============

Use your system's packages unless you need something they don't build.
Build from source if you do, or to work on Cyrus SASL itself.

Upgrading?  Read the :doc:`release notes <release-notes/index>` first.
Some mechanisms and build options are gone in 2.2.

.. _installation_quick:

Packages
========

Most systems ship Cyrus SASL.  The library and its plugins are usually
split into several packages, so install the ones for the mechanisms you
use:

* Debian and Ubuntu: ``libsasl2-2``, ``libsasl2-modules``,
  ``libsasl2-modules-gssapi-mit``, ``sasl2-bin`` (saslauthd and the
  utilities), and ``libsasl2-dev`` to build applications.
* Fedora, RHEL and derivatives: ``cyrus-sasl-lib``, ``cyrus-sasl-plain``,
  ``cyrus-sasl-scram``, ``cyrus-sasl-gssapi``, ``cyrus-sasl`` (saslauthd),
  and ``cyrus-sasl-devel``.
* FreeBSD: ``security/cyrus-sasl2`` and ``security/cyrus-sasl2-saslauthd``.
* macOS: Homebrew's ``cyrus-sasl``.

Then go to `Configuration`_.

.. _installation_detailed:

Building from source
====================

Before you build
----------------

Decide these first; they pick your configure options:

1. **Mechanisms.**  PLAIN (over TLS), SCRAM, GSSAPI and GS2 (Kerberos),
   EXTERNAL and ANONYMOUS.  Most sites want SCRAM, PLAIN, or both.
2. **How passwords are checked.**

   * SCRAM needs an auxprop backend that stores the user's secret:
     sasldb, SQL or LDAPDB.
   * PLAIN can use an auxprop backend or saslauthd.  Use saslauthd to
     check passwords against PAM, LDAP, Kerberos or IMAP.
   * GSSAPI and GS2 use your Kerberos infrastructure.

3. **Which auxprop backend.**  sasldb with LMDB (recommended), GDBM or
   NDBM; SQL with MySQL/MariaDB, PostgreSQL or SQLite 3; or LDAPDB.
4. **Which saslauthd module,** if any: PAM, LDAP, Kerberos 5, rimap,
   httpform, shadow or getpwent.

Requirements
------------

* A C compiler and ``make``.
* OpenSSL.  SCRAM and saslauthd use it.  Windows builds can use CNG
  instead.
* ICU, for SCRAM's SASLprep of usernames and passwords.  Without it,
  configure warns and the ``saslprep`` option defaults to ``raw``.
* For sasldb: `LMDB <https://www.symas.com/lmdb>`_ or
  `GDBM <https://www.gnu.org/software/gdbm/>`_.  NDBM comes with most
  systems.
* For SQL: the client libraries for
  `MySQL <https://www.mysql.com>`_ or `MariaDB <https://mariadb.org>`_,
  `PostgreSQL <https://www.postgresql.org>`_, or
  `SQLite 3 <https://www.sqlite.org>`_.
* For LDAPDB and saslauthd's LDAP module:
  `OpenLDAP <https://www.openldap.org>`_.
* For GSSAPI and GS2: `MIT Kerberos <https://web.mit.edu/kerberos/>`_ or
  `Heimdal <https://github.com/heimdal/heimdal>`_.
* For saslauthd's PAM module: the PAM headers.
* To build from git: autoconf, automake, libtool and pkg-config.

Getting the source
------------------

Fetch the latest Cyrus SASL tarball and its ``.sig`` from
https://github.com/cyrusimap/cyrus-sasl/releases

Check the signature::

    gpg --verify cyrus-sasl-2.1.28.tar.gz.sig cyrus-sasl-2.1.28.tar.gz

These keys sign releases:

* 2.1.28 and later: ``DEA1 999F 0CDB 1AAE BA00  1E0D BEE3 E3B4 D2F0 6546``
* 2.1.27 and earlier: ``829F 339F 8C29 6FE8 0F40  9D93 E3D7 C118 C7B9 F46A``
  (Partha Susarla)

The holder of the older key signed the handoff to the newer one in
`issue #710 <https://github.com/cyrusimap/cyrus-sasl/issues/710>`_.
Fetch either key from a keyserver by its fingerprint, and check the
fingerprint gpg prints, not just the key ID.

Or clone the repository, and generate ``configure``::

    git clone https://github.com/cyrusimap/cyrus-sasl.git
    cd cyrus-sasl
    NOCONFIGURE=1 ./autogen.sh

Contributors should read the :ref:`developer guide <sasldevinstallguide>`.

Configuring the build
---------------------

Run ``./configure --help`` for the full list.  The ones that matter
most:

``--prefix=DIR``
    Where to install.  Default ``/usr/local``.

``--with-plugindir=DIR``
    Where plugins go, and where the library looks for them.  Default
    ``$libdir/sasl2``.

``--with-configdir=DIR``
    Where the library looks for application config files, a
    colon-separated list.  Default ``$plugindir:$sysconfdir/sasl2``.

``--disable-scram``, ``--disable-gssapi``, ``--disable-plain``, ``--disable-anon``
    Don't build a mechanism you won't use.  Each plugin the library
    finds is loaded, even if :option:`mech_list` leaves it out.

``--with-dblib=lmdb|gdbm|ndbm|none``
    The sasldb backend.  The default picks the first one it finds.
    Use ``none`` if you don't use sasldb.

``--with-dbpath=FILE``
    The sasldb file.  Default ``/etc/sasldb2``.

``--enable-sql``, ``--with-mysql=DIR``, ``--with-pgsql=DIR``, ``--with-sqlite3=DIR``
    The SQL auxprop plugin and its databases.

``--enable-ldapdb``, ``--with-ldap=DIR``
    The LDAPDB auxprop plugin.  ``--with-ldap`` also gives saslauthd
    its LDAP module.

``--with-saslauthd=DIR``, ``--without-saslauthd``
    saslauthd's state directory, where its socket lives, or don't build
    it.

``--with-pam``, ``--without-pam``
    saslauthd's PAM module.

``--with-gss_impl=mit|heimdal|auto``
    The Kerberos implementation for GSSAPI and GS2.

``--enable-static``
    Build ``libsasl2.a`` too, with the plugins built in.

LDAPDB and OpenLDAP depend on each other: OpenLDAP needs SASL to build
with SASL support, and LDAPDB needs OpenLDAP.  Build Cyrus SASL without
LDAPDB, then OpenLDAP, then Cyrus SASL again with ``--enable-ldapdb``.

Building and installing
-----------------------

::

    ./configure [options]
    make
    make check
    make install

``make check`` needs Python 3.  Some tests also need socket_wrapper and
a Kerberos KDC, and are skipped without them.  See :ref:`testing`.

``make install`` puts the plugins in the plugin directory you
configured.  The library looks only there, so don't move them, and
don't symlink an old ``/usr/lib/sasl2`` to them.  To replace a system
copy, configure with the same ``--prefix`` and ``--with-plugindir`` it
used.

.. _installation_config:

Configuration
=============

An application passes SASL options in one of two ways:

* From its own configuration file, through the ``SASL_CB_GETOPT``
  callback.  Check its documentation.
* From ``<app>.conf`` in the config directory, where ``<app>`` is the
  name the application gives ``sasl_server_init()``.  For example,
  ``/usr/local/lib/sasl2/Sendmail.conf``.

Options from the application win over the ``.conf`` file.

Set ``pwcheck_method`` and ``auxprop_plugin`` to match the choices you
made above.  For example, ``pwcheck_method: saslauthd`` to check
passwords with saslauthd.  The :ref:`options <options>` page lists
them all, and the :ref:`sysadmin guide <sysadmin>` explains how the
pieces fit together.

If you use saslauthd, start it at boot with the module you chose, for
example ``saslauthd -a pam``.

``SASL_PLUGINDIR`` and ``SASL_CONFDIR`` in the environment override the
plugin and config directories.  The library ignores them in setuid and
setgid programs.

Platforms
=========

Cyrus SASL builds and is tested on Linux, macOS, FreeBSD and Windows.
Other Unix systems should work.

* :ref:`macOS <install-macos>`
* :ref:`Windows <install-windows>`
* :ref:`OS/390 <install-os390>`

.. toctree::
    :hidden:

    developer/installation
    macosx.rst
    windows.rst
    os390.rst
