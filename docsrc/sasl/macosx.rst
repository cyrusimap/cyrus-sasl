.. _install-macos:

======================================
Building and using Cyrus SASL on macOS
======================================

macOS ships an old Cyrus SASL as ``/usr/lib/libsasl2.dylib``.  Build
your own if you need a current one, and link your applications against
it rather than the system's.

Building
========

Install the tools and OpenSSL with `Homebrew <https://brew.sh>`_::

    brew install autoconf automake libtool pkg-config openssl@3

Then build as on Unix, pointing ``configure`` at OpenSSL::

    NOCONFIGURE=1 ./autogen.sh
    ./configure --with-openssl="$(brew --prefix openssl@3)"
    make
    sudo make install

Or install Homebrew's ``cyrus-sasl``, which does this for you.

The framework
=============

By default, ``make install`` also creates
``/Library/Frameworks/SASL2.framework``, a wrapper around the
``libsasl2.dylib`` you installed, so that applications can link with
``-framework SASL2``.  Configure with ``--disable-macos-framework`` if
you don't want it, or can't write to ``/Library/Frameworks``.
