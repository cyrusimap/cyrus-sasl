.. _sasldevinstallguide:

===========================
Cyrus SASL Developer Guide
===========================

Compile from source
===================

Fetch the source
-----------------

Fetch from git
##############

If you're not familiar with Git, there are detailed instructions in the :ref:`Cyrus IMAPd GitHub guide <cyrusimap:github-guide>`.

Cyrus SASL is at https://github.com/cyrusimap/cyrus-sasl

To contribute, we recommend `forking the code <https://help.github.com/articles/fork-a-repo/>`_ then issuing a pull request when you're ready.

Once forked on GitHub, you can obtain a copy by::

        git clone https://github.com/YOUR-USERNAME/REPOSITORY-NAME.git

You will then want to set your local copy to get its changes from the original repository, so it stays in sync. Use ``git remote -v`` to show the current origins of your clone which will currently be your fork::

        git remote -v
        origin  https://github.com/YOUR_USERNAME/YOUR_FORK.git (fetch)
        origin  https://github.com/YOUR_USERNAME/YOUR_FORK.git (push)

We want to set that instead to point to the primary original upstream repository::

        git remote add upstream https://github.com/cyrusimap/cyrus-sasl.git

Now we can check to see that the upstream is set::

        git remote -v
        origin    https://github.com/YOUR_USERNAME/YOUR_FORK.git (fetch)
        origin    https://github.com/YOUR_USERNAME/YOUR_FORK.git (push)
        upstream  https://github.com/cyrusimap/cyrus-sasl.git (fetch)
        upstream  https://github.com/cyrusimap/cyrus-sasl.git (push)

We recommend you create a topic branch and make your changes (don't forget to test!). Using a topic branch means you can keep your master
source in sync without affecting your changes. It also means that if your patch undergoes further revisions before inclusion, you
can easily do so.


Unpack from tarball
###################

Cyrus SASL releases are available to download in tarball format from
https://github.com/cyrusimap/cyrus-sasl/releases

Dependencies
------------

See :ref:`Requirements <installation_detailed>` in the installation
guide.  From git you also need autoconf, automake, libtool and
pkg-config.

Compiling
---------

From git, generate ``configure`` first::

    NOCONFIGURE=1 ./autogen.sh

Then::

    ./configure [options]
    make
    make check

Run ``./autogen.sh`` again after changing ``configure.ac``, a
``Makefile.am`` or anything in ``m4/``.

See :ref:`testing` for what ``make check`` runs and what it needs.
