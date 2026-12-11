.. _install-windows:

==============================
Building Cyrus SASL on Windows
==============================

There are two ways to build on Windows: the Visual Studio solutions in
``win32``, and ``configure`` under MSYS2 with MinGW.  CI builds both.
saslauthd doesn't build on Windows.

Visual Studio
=============

You need Visual Studio 2015 or later with a Windows 10 SDK, and OpenSSL
built for the same platform.  Only x64 is tested.

The solutions are in ``win32``:

* ``cyrus-sasl-core.sln``: ``sasl2.dll``, with ANONYMOUS, PLAIN and
  SCRAM built in.
* ``cyrus-sasl-sasldb.sln``: the sasldb plugin and library.  Needs LMDB.
* ``cyrus-sasl-gssapiv2.sln``: the GSSAPI plugin.  Needs MIT Kerberos.
* ``cyrus-sasl-common.sln``: the common code plugins share.
* ``cyrus-sasl-all-in-one.sln``: all of the above.

The projects look for dependencies under ``SaslDependencyRoot``, set in
``win32\cyrus-sasl.props``: put each one's headers in ``include`` and
its libraries in ``lib`` there, or point ``win32\openssl.props`` and
``win32\sasldb.props`` at them.

Build from a developer command prompt::

    msbuild win32\cyrus-sasl-core.sln /t:sasl2 /p:Configuration=Release /p:Platform=x64

Add ``/p:SaslCryptoBackend=cng`` to use Windows CNG instead of OpenSSL,
or ``/p:SaslCryptoBackend=callbacks`` to require the application to
supply its crypto through ``SASL_CB_CRYPTO``.  CNG needs Windows 10 or
later.

``win32\README.md`` covers the projects, Conan, and the NMake build in
more detail.

MinGW
=====

Install `MSYS2 <https://www.msys2.org>`_, open a UCRT64 shell, and
install the tools::

    pacman -S make mingw-w64-ucrt-x86_64-{gcc,autotools,pkgconf,openssl}

Then build as on Unix::

    NOCONFIGURE=1 ./autogen.sh
    ./configure --with-dblib=none --without-saslauthd --without-pam
    make

Finding plugins
===============

The library reads the plugin and config directories from the registry,
under ``HKEY_LOCAL_MACHINE``.  The key and value names depend on the
build.

Visual Studio
    Key ``SOFTWARE\Carnegie Mellon\Project Cyrus\SASL Library``,
    values ``SearchPath`` (plugins) and ``ConfFile`` (config).  Without
    them, both are ``C:\CMU\bin\sasl2``.

MinGW
    Key ``SOFTWARE\Project Cyrus\SASL Library``, values ``PluginDir``
    and ``ConfDir``.  Without them, the directories given to
    ``configure``.

Separate several directories with ``;``.  An application can name the
plugin directory itself with a ``SASL_CB_GETPATH`` callback.
