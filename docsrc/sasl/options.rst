.. _options:

=======
Options
=======

This document contains information on what options are used by the
Cyrus SASL library and bundled mechanisms.  The most commonly used
options (and those that are therefore most commonly misunderstood
are :option:`pwcheck_method` and :option:`auxprop_plugin`.  Please ensure
that you have configured these correctly if things don't seem to
be working right.  Additionally, :option:`mech_list` can be an easy
way to limit what mechanisms a given application will use.

.. contents::
    :depth: 1
    :local:

SASL Library
============

.. option:: authdaemon_path [<path>]

   Path to Courier-IMAP authdaemond's unix socket.

   Default: /dev/null

.. option:: auto_transition [yes|noplain|no]

   When set to 'yes' or 'noplain',
   and when using an auxprop plugin, automatically transition
   users to other mechs when they do a successful plaintext
   authentication.  When set to 'noplain', only non-plaintext secrets
   will be written.  *Note that the only mechanisms (as currently
   implemented) which don't use plaintext secrets are
   OPAQUE and SCRAM.*

   Default: no

.. option:: canon_user_plugin [<name>]

   Name of canon_user plugin to use

   Default: INTERNAL

.. option:: log_level [<numeric log level>]

   **Numeric** Logging Level (see ``SASL_LOG_*`` in ``sasl.h``
   for values and descriptions)

   Default: 1 (SASL_LOG_ERR)

.. option:: syslog_facility [<facility>]

   Syslog facility used by the library's default logger, when the
   application has no ``SASL_CB_LOG`` callback: one of ``auth``,
   ``authpriv``, ``daemon``, ``mail``, ``news``, ``user`` or
   ``local0`` through ``local7``.

   Default: auth

.. option:: mech_list [<mechanism list>]

   Whitespace separated list of mechanisms to allow (e.g. 'plain
   scram').  Used to restrict the mechanisms to a subset of the installed
   plugins.

   When several installed plugins provide the same mechanism, the server
   lists it once and uses the plugin whose file name sorts first (for
   example ``libcrudeoauth`` before ``liboauthbearer``), of those that
   can be used for the connection.  If that plugin can't be used, such
   as a plugin that needs a callback the application doesn't have, the
   next one is used instead.

   Default: empty (use all available plugins)

.. option:: plugin_list [<path>]

   Location of Plugin list (Unsupported)

   Default: none

.. option:: pwcheck_method [<list of mechanisms>]

   Whitespace separated list of mechanisms used to verify passwords,
   used by sasl_checkpass. Possible values: 'auxprop', 'saslauthd',
   'pwcheck', 'authdaemond' [if compiled with --with-authdaemond])
   and 'alwaystrue' [if compiled with --enable-alwaystrue])

   Default: auxprop

.. option:: saslauthd_path [<path>]

   Path to saslauthd run directory (**including** the "/mux" named pipe)

.. option:: saslprep [icu|ascii|raw]

   How SCRAM prepares usernames and passwords, which RFC 5802 requires to
   be SASLprep'd (RFC 4013). Applies to both clients and servers.

   * ``icu``: full SASLprep using ICU. Input that SASLprep rejects
     (invalid UTF-8, prohibited or unassigned characters) is refused.
     Only available when built with ICU (``--with-icu``).
   * ``ascii``: refuse non-ASCII and control characters, the alternative
     RFC 5802 allows when SASLprep isn't available.
   * ``raw``: use the octets as given, as earlier releases did. Not
     conformant: a password that SASLprep changes won't match a peer
     that prepares it.

   Unless this is ``raw``, PLAIN also refuses messages that aren't valid
   UTF-8.

   Default: ``icu`` when built with ICU, otherwise ``raw``

.. option:: scram_secret_generate [yes|no]

   When a password is set, also store a SCRAM secret (``authPassword``):
   a salted, iterated hash SCRAM authenticates with, instead of the
   plaintext ``userPassword``.  See :ref:`the FAQ <faq-plaintext>` for
   storing no plaintext at all.

   Default: no

.. option:: scram_iteration_counter [<number>]

   Iterations for the SCRAM secrets the server generates, from 4096 to
   10000000.

   Default: 4096

Auxiliary Property Plugin
=========================

.. option:: auxprop_plugin [<list of plugin names>]

   Name of auxiliary plugin to use, you may specify a space-separated
   list of plugin names, and the plugins will be queried in order.

   Default: empty - queries all plugins.

GSSAPI
======

.. option:: keytab [<path>]

   Location of keytab file

   Default: /etc/krb5.keytab (system dependant)

.. option:: ccache_store [<path>]

   Location where cached credentials are stored, For example this could
   be FILE:/path/to/credstore/krb5cc_%U. Formatting options are:

   %u UID of the logged in user (only valid for existing UNIX users)
   %U username of the logged in user
   %e EUID of the executing process user
   %E username of the executing process user
   %p PID process ID of the executing process
   %% a literal %

   Note that not all formatting options may be available for all target
   environments. See the log files for indications in run-time. If this
   option can not be parsed correctly credentials cache will fall-back to
   the contents of the KRB5CCNAME environment variable, if it is set.

   Each value is substituted once and never expanded again. A username
   that isn't safe as a single path component (one containing "/", "\" or
   a control character, or one that is empty, "." or "..") can't be used
   for %U, and a value that can't be resolved (such as %u for a user with
   no local account) can't be used either. In those cases the client's
   credentials are not stored, and authentication continues.

   If this option is omitted, credentials delegation will not be enabled.

   See MIT Kerberos documentation on more information about credentials
   cache storage.

   Default: None, if omitted, no credentials cache/delegation and if left
   empty or invalid KRB5CCNAME will be used.

.. option:: ad_compat [yes | no]

   When set to 'yes', 'on', '1' or 'true', a client will request both
   confidentiality and integrity when required by Active Directory.

   Default: no

.. option:: service_principal [<GSS_C_NT_HOSTBASED_SERVICE> | *]

   Service principal to use when accepting a connection as a server. The
   principal name must be in GSS_C_NT_HOSTBASED_SERVICE form, e.g.
   "someservice@someinstance" or "someservice", or the string "*", which
   causes the server to accept any valid principal present in its keytab.

   Default: <SASL Service Name>@<Server FQDN>

.. option:: gssapi_client_principal [<principal>]

   Client principal to authenticate as, such as "HOST$@EXAMPLE.ORG".  The
   client uses this principal's credentials from the credential cache or
   the client keytab (KRB5_CLIENT_KTNAME) instead of the default ones.
   This is a client option: the application must supply it through its
   getopt callback.  It doesn't change the authorization identity.

   Default: the credential cache's principal, or the first principal in
   the client keytab

.. option:: gssapi_target_principal [<principal>]

   Kerberos principal of the server, such as "imap/mail.example.org@EXAMPLE.ORG".
   Use this when the server's principal doesn't match the host name the
   client connects to.  This is a client option: the application must
   supply it through its getopt callback.

   Default: <SASL Service Name>@<Server FQDN>

LDAPDB
======

.. option:: ldapdb_uri [<list of URIs>]

   URI to the LDAP server. You can specify a space-separated list of URIs -
   ldapi:// or ldaps://ldap1/ ldaps://ldap2/

   Default: none

.. option:: ldapdb_id [<auth id>]

   ldap SASL authentication id

   Default: none

.. option:: ldapdb_mech [<mechanism>]

   LDAP SASL mechanism for authentication.

   Default: none

.. option:: ldapdb_pw [<password>]

   LDAP password for SASL authentication id

   Default: none

.. option:: ldapdb_rc [<filename>]

   The filename specified here will be put into the server's LDAPRC
   environment variable, and libldap-specific config options may be set
   in that ldaprc file.

   The main purpose behind this option is to allow
   a client TLS certificate to be configured, so that SASL/EXTERNAL may
   be used between the SASL server and the LDAP server. This is the most
   optimal way to use this plugin when the servers are on separate machines.

   Default: none

.. option:: ldapdb_starttls [try|demand]

   Use StartTLS.  This option may be set to 'try' or 'demand'.
   When set to "try" any failure in StartTLS is ignored.
   When set to "demand" then any failure aborts the connection.

   Default: none

.. option:: ldapdb_canon_attr [<user's canonical name>]

   Use the value of the specified attribute as the user's
   canonical name. The attribute will be looked up in the user's LDAP
   entry. This setting must be configured in order to use LDAPDB as
   a canonuser plugin.

   Default: none

Notes on LDAPDB
---------------

Unlike other LDAP-enabled plugins for other services that are common
on the web, this plugin does not require you to configure DN search
patterns to map usernames to LDAP DNs. This plugin requires SASL name
mapping to be configured on the target slapd. This approach keeps the
LDAP-specific configuration details in one place, the slapd.conf, and
makes the configuration of remote services much simpler.

This plugin is not for use with slapd itself. When OpenLDAP is
built with SASL support, slapd uses its own internal auxprop and
canonuser module.

By default, without configuring anything else, slapd will fail to load
the ldapdb module when it's present. This is as it should be. If you
don't like the "auxpropfunc: error -7" message that is sent to syslog
by slapd, you can stop it by creating /usr/lib/sasl2/slapd.conf with::

   auxprop_plugin: slapd

which will force the SASL library to ignore all other auxprop modules.

Examples
--------

::

   ldapdb_uri: ldap://ldap.example.com
   ldapdb_id: root
   ldapdb_pw: secret
   ldapdb_mech: SCRAM-SHA-512
   ldapdb_canon_attr: uid

The LDAP server must be configured to map the SASL authcId "root" into a DN
that has proxy authorization privileges to every account that is allowed to
login to this server. (See the OpenLDAP Admin Guide section 10 for
details.)

::

   ldapdb_uri: ldapi://
   ldapdb_mech: EXTERNAL

This configuration assumes an LDAP server is on the same server that is
using SASL and the underlying OS is \*NIX based (ldapi:// requires UNIX domain
sockets).  This is fast and secure, and needs no username or password to be
stored.  The slapd.conf will need to map these usernames to LDAP DNs:

::

   sasl-regexp uidNumber=(.*)\\+gidNumber=(.*),cn=peercred,cn=external,cn=auth
       ldap:///dc=example,dc=com??sub?(&(uidNumber=$1)(gidNumber=$2))


   sasl-regexp uid=(.*),cn=external,cn=auth
       ldap:///dc=example,dc=com??sub?(uid=$1)

OAUTHBEARER
===========

.. option:: bearer_validator [<plugin name>]

   Name of the bearer token validator plugin that checks OAUTHBEARER and
   XOAUTH2 tokens for applications that don't check them themselves.
   An application that registers a ``SASL_CB_SERVER_BEARER`` callback
   (see :saslman:`sasl_server_bearer_t(3)`) checks its own, and this
   option doesn't apply to it.  The plugin may have options of its own.

   Default: none.  Without a validator or the application's callback,
   the server doesn't offer OAUTHBEARER or XOAUTH2.

.. option:: oauthbearer_openid_configuration [<URL>]

   URL of the authorization server's OpenID Connect discovery document,
   sent to a client whose token is rejected, so it can find where to get
   a new one.  For example,
   ``https://sso.example.org/.well-known/openid-configuration``.

   Default: none

SASLDB
======

.. option:: sasldb_path [<path to sasldb file>]

   Path to sasldb file

   Default: /etc/sasldb2 (system dependant)

.. option:: sasldb_mapsize [<size in bytes>]

   For sasldb with LMDB. Size of the memory map used by the DB. This is also the maximum possible
   size of the database, so it must be set to a value large enough to contain
   all the desired user records.

   Default: 1048576 bytes

.. option:: sasldb_maxreaders [<max threads>]

   For sasldb with LMDB. Maximum number of threads (or processes) that may concurrently read the
   database.

   Default: 126

Notes on sasldb with LMDB
-------------------------

The OpenLDAP LMDB library is an extremely compact, extremely high performance
B+tree database. The code for it is available in the regular OpenLDAP source
distributions and it is distributed under the terms of the OpenLDAP Public License.

Full documentation, plus papers and presentations are available on
`the LMDB page <symas.com/lmdb/>`_.

SQL Plugin
==========

.. option:: sql_engine [<name>]

   Name of SQL engine to use (possible values: 'mysql', 'pgsql', 'sqlite', 'sqlite3').

   Default: mysql

.. option:: sql_hostnames [<list of SQL servers>]

   Comma separated list of SQL servers (in host[:port] format).  For
   MySQL and PostgreSQL, an entry that starts with ``/`` is a Unix
   socket: the socket file for MySQL, or the directory that holds it
   for PostgreSQL.

.. option:: sql_user <username>

   Username to use for authentication to the SQL server.

.. option:: sql_passwd <password>

   Password to use for authentication to the SQL server.

.. option:: sql_database <database name>

   Name of the database which contains the auxiliary properties.

.. option:: sql_select <statement>

   SELECT statement to use for fetching properties.  This option is
   **required** in order to use the SQL plugin.

.. option:: sql_insert <statement>

   INSERT statement to use for creating properties for new users.

.. option:: sql_update <statement>

   UPDATE statement to use for modifying properties.

.. option: sql_usessl [yes | no]

   When set to 'yes', 'on', '1' or 'true', a secure connection will
   be made to the SQL server.

   Default: no

Notes on SQL
------------

The sql_insert and sql_update options are
optional and are only needed if you wish to allow the SASL library
(e.g., saslpasswd2) and plugins (e.g., SCRAM) to write properties to the
SQL server.  If used, both statements MUST be provided so that
properties can be added, changed and deleted.

NOTE: The columns for writable properties MUST accept NULL values.

The SQL statements provided in the sql_select,
sql_insert and sql_update options can contain
arguments which will be substituted with the appropriate values.  The
valid arguments are:

%u
  Username whose properties are being fetched/stored.
%p
  Name of the property being fetched/stored.  This could
  technically be anything, but SASL authentication will try
  userPassword and cmusaslsecretMECHNAME (where MECHNAME is the
  name of a SASL mechanism).
%r
  Realm to which the user belongs.  This could be the
  kerberos realm, the FQDN of the computer the SASL application is
  running on or whatever is after the @ on a username.  (read the
  realm documentation).
%v
  Value of the property being stored (INSERT or
  UPDATE only!). This could technically be anything depending on
  the property itself, but is generally a userPassword.

Note: DO NOT put quotes around the entire SQL
statement, but each individual %u, %r and %v argument MUST be
quoted.


Examples
--------


   ``sql_select: SELECT %p FROM user_table WHERE username = '%u' and realm = '%r'``

would send the following statement to SQL for user "bovik" and
the default realm for the machine "madoka.surf.org.uk"::

   SELECT userPassword FROM user_table WHERE username = 'bovik' and
   realm = 'madoka.surf.org.uk'

::

  sql_insert: INSERT INTO user_table (username, realm, %p) VALUES ('%u', '%r', '%v')

would generate the following statement to SQL for user "bovik" in
realm "madoka.surf.org.uk" with userPassword "wert"::

   INSERT INTO user_table (username, realm, userPassword) VALUES
   ('bovik', 'madoka.surf.org.uk', 'wert');


Note that all substitutions do not have to be used. For instance,

::

   SELECT password FROM auth WHERE username = '%u'

is a valid value for sql_select.
