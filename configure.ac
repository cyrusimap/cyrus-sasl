dnl configure.ac for the SASL library
dnl Rob Siemborski
dnl Rob Earhart
dnl $Id: configure.ac,v 1.224 2011/09/22 14:44:15 mel Exp $
dnl
dnl Copyright (c) 2001 Carnegie Mellon University.  All rights reserved.
dnl
dnl Redistribution and use in source and binary forms, with or without
dnl modification, are permitted provided that the following conditions
dnl are met:
dnl
dnl 1. Redistributions of source code must retain the above copyright
dnl    notice, this list of conditions and the following disclaimer. 
dnl
dnl 2. Redistributions in binary form must reproduce the above copyright
dnl    notice, this list of conditions and the following disclaimer in
dnl    the documentation and/or other materials provided with the
dnl    distribution.
dnl
dnl 3. The name "Carnegie Mellon University" must not be used to
dnl    endorse or promote products derived from this software without
dnl    prior written permission. For permission or any other legal
dnl    details, please contact  
dnl      Office of Technology Transfer
dnl      Carnegie Mellon University
dnl      5000 Forbes Avenue
dnl      Pittsburgh, PA  15213-3890
dnl      (412) 268-4387, fax: (412) 268-7395
dnl      tech-transfer@andrew.cmu.edu
dnl
dnl 4. Redistributions of any form whatsoever must retain the following
dnl    acknowledgment:
dnl    \"This product includes software developed by Computing Services
dnl     at Carnegie Mellon University (http://www.cmu.edu/computing/).\"
dnl
dnl CARNEGIE MELLON UNIVERSITY DISCLAIMS ALL WARRANTIES WITH REGARD TO
dnl THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
dnl AND FITNESS, IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
dnl FOR ANY SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
dnl WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
dnl AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
dnl OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
dnl

AC_PREREQ([2.69])

dnl
dnl REMINDER: When changing the version number here, please also update
dnl the values in win32/include/config.h and include/sasl.h as well.
dnl
AC_INIT([cyrus-sasl],[2.1.28],[https://github.com/cyrusimap/cyrus-sasl/issues],[cyrus-sasl],[https://www.cyrusimap.org])

AC_CONFIG_MACRO_DIR([m4])

dnl use ./config.cache as the default cache file.
dnl we require a cache file to successfully configure our build.
if test $cache_file = "/dev/null"; then
cache_file="./config.cache"
AC_CACHE_LOAD
fi

AC_CONFIG_AUX_DIR(config)
AC_CANONICAL_HOST
AC_CANONICAL_TARGET

AM_INIT_AUTOMAKE([1.11 tar-ustar dist-bzip2 foreign -Wno-portability subdir-objects])

DIRS=""

AC_ARG_ENABLE(cmulocal,
              AS_HELP_STRING([--enable-cmulocal],[enable local mods for CMU]),
              [],
              enable_cmulocal=no)

AC_ARG_ENABLE(sample,
              AS_HELP_STRING([--disable-sample],[don't compile the sample code]),
              [],
              enable_sample=yes)

AC_PROG_CC
AX_PROG_CC_FOR_BUILD
AC_PROG_CPP
AC_PROG_AWK
AC_PROG_LN_S
AC_PROG_MAKE_SET
AC_PROG_INSTALL
AC_USE_SYSTEM_EXTENSIONS

AC_ARG_WITH(threads,
            AS_HELP_STRING([--with-threads=auto|pthread|nt|no], [threading support to build with (default: auto)]),
            [],
            with_threads=auto)

sasl_threads=
if test "$with_threads" = no; then
    sasl_threads=no
fi
if test -z "$sasl_threads" && (test "$with_threads" = nt || test "$with_threads" = auto); then
    SASL2_NT_THREADS
    if test "$sasl2_cv_nt_threads" = yes; then
        sasl_threads=nt
    elif test "$with_threads" = nt; then
        AC_MSG_ERROR(NT threads not found)
    fi
fi
if test -z "$sasl_threads" && (test "$with_threads" = pthread || test "$with_threads" = auto); then
    AX_PTHREAD
    if test "$ax_pthread_ok" = yes; then
        sasl_threads=pthread
        LIBS="$PTHREAD_LIBS $LIBS"
        CFLAGS="$CFLAGS $PTHREAD_CFLAGS"
        CXXFLAGS="$CXXFLAGS $PTHREAD_CFLAGS"
        CC="$PTHREAD_CC"
        CXX="$PTHREAD_CXX"
    elif test "$with_threads" = pthread; then
        AC_MSG_ERROR(pthread library not found)
    fi
fi
if test -z "$sasl_threads" && test "$with_threads" != "auto"; then
    AC_MSG_ERROR(Unrecognised thread implementation $with_threads)
fi

dnl check for -R, etc. switch
CMU_GUESS_RUNPATH_SWITCH

dnl xxx compatibility
AC_ARG_WITH(staticsasl, AS_HELP_STRING([--with-staticsasl], [obsolete; use --enable-static]))
if test "$with_staticsasl" = yes; then
	enable_shared=yes
	enable_static=yes
fi

save_target=$target
if test -z "$target"; then
	target="NONE"
fi

# new libtool
AC_DISABLE_STATIC([])
LT_INIT([win32-dll])
gl_LD_VERSION_SCRIPT

target=$save_target

if test "$enable_static" = yes; then
	SASL_STATIC_LIB=libsasl2.a
else
	SASL_STATIC_LIB=
fi
AC_SUBST(SASL_STATIC_LIB)
SASL_STATIC_LIBS=

AC_ARG_ENABLE(staticdlopen, AS_HELP_STRING([--enable-staticdlopen], [try dynamic plugins when libsasl is static]),
                enable_staticdlopen=$enableval,
                enable_staticdlopen=no)

if test "$enable_staticdlopen" = yes; then
  AC_DEFINE(TRY_DLOPEN_WHEN_STATIC,[],[Should we try to dlopen() plugins while statically compiled?])
fi

if test "$ac_cv_c_compiler_gnu" = yes; then
  CFLAGS="-Wall -W ${CFLAGS}"
fi

dnl Sanitizers, for testing: run "make check" to have the conformance
dnl suite report any memory or undefined-behavior error as a failure.
AC_ARG_ENABLE(sanitizers,
  AS_HELP_STRING([--enable-sanitizers@<:@=LIST@:>@],
    [build with the comma-separated -fsanitize LIST, for testing
     (default LIST: address,undefined)]),
  enable_sanitizers=$enableval,
  enable_sanitizers=no)

if test "$enable_sanitizers" != no; then
  if test "$enable_sanitizers" = yes; then
    enable_sanitizers="address,undefined"
  fi
  SANITIZER_FLAGS="-fsanitize=$enable_sanitizers -fno-sanitize-recover=all -fno-omit-frame-pointer"
  CFLAGS="$CFLAGS $SANITIZER_FLAGS"
  LDFLAGS="$LDFLAGS $SANITIZER_FLAGS"
  AC_MSG_CHECKING([whether the compiler supports $SANITIZER_FLAGS])
  AC_LINK_IFELSE([AC_LANG_PROGRAM([], [])],
    [AC_MSG_RESULT(yes)],
    [AC_MSG_RESULT(no)
     AC_MSG_ERROR([the compiler or its sanitizer runtimes don't support -fsanitize=$enable_sanitizers; try a subset such as --enable-sanitizers=address, or another compiler])])
fi
AM_CONDITIONAL(SANITIZERS, test "$enable_sanitizers" != no)

dnl -Werror is added to CFLAGS only after every check has run: under
dnl -Werror, harmless warnings in autoconf's test programs would make
dnl checks fail and silently change what gets built.
AC_ARG_ENABLE(werror,
  AS_HELP_STRING([--enable-werror],
    [treat compiler warnings as errors (for developers and CI)]),
  enable_werror=$enableval,
  enable_werror=no)

AC_ARG_WITH(purecov, AS_HELP_STRING([--with-purecov], [link with purecov]))
if test "$with_purecov" = yes; then
  AC_CHECK_PROGS(PURECOV, purecov)
fi
AC_ARG_WITH(purify, AS_HELP_STRING([--with-purify], [link with purify]))
if test "$with_purify" = yes; then
  AC_CHECK_PROGS(PURIFY, purify)
fi

AM_CONDITIONAL(SAMPLE, test "$enable_sample" = yes)

dnl call before we do the LMDB checks
CMU_SOCKETS

dnl we extracted this to config/sasldb.m4
SASL_DB_PATH_CHECK()
SASL_DB_CHECK()

AC_ARG_ENABLE(keep_db_open, AS_HELP_STRING([--enable-keep-db-open], [keep the sasldb handle open, for performance]),
                keep_db_open=$enableval,
                keep_db_open=no)

# Disable if LMDB is not used
if test "$dblib" != lmdb; then
  keep_db_open=no
fi

if test "$keep_db_open" = yes; then
  AC_DEFINE(KEEP_DB_OPEN,[],[Should we keep handle to DB open in SASLDB plugin?])
fi
AC_MSG_CHECKING(if DB handle is kept open in SASLDB)
AC_MSG_RESULT($keep_db_open)

AC_CHECK_LIB(dl, dlopen, SASL_DL_LIB="-ldl", SASL_DL_LIB="")
AC_SUBST(SASL_DL_LIB)

dnl /dev/random ?

AC_ARG_WITH(devrandom, AS_HELP_STRING([--with-devrandom=PATH], [read random numbers from PATH (default: /dev/urandom)]),
  devrandom=$withval,
  devrandom=/dev/urandom)
AC_MSG_CHECKING(PRNG to use)
AC_MSG_RESULT($devrandom)
AC_DEFINE_UNQUOTED(SASL_DEV_RANDOM, "$devrandom", [File to use for source of randomness])

dnl Do we need leading underscores on our symbols?

AC_CHECK_PROGS(NM, nm)

AC_MSG_CHECKING(for underscore before symbols)
AC_CACHE_VAL(sasl_cv_uscore,[
    echo "int main(){int i=1; return 0;}
    void foo(){int i=6;}" > conftest.c
    ${CC} -o a.out conftest.c > /dev/null
    if (${NM} a.out | grep _foo) > /dev/null; then
      sasl_cv_uscore=yes
    else
      sasl_cv_uscore=no
    fi])
AC_MSG_RESULT($sasl_cv_uscore)
rm -f conftest.c a.out

if test $sasl_cv_uscore = yes; then
  if test $ac_cv_lib_dl_dlopen = yes ; then
	AC_MSG_CHECKING(whether dlsym adds the underscore for us)
	cmu_save_LIBS="$LIBS"
	LIBS="$LIBS $SASL_DL_LIB"
	AC_CACHE_VAL([sasl_cv_dlsym_adds_uscore],
	             [AC_RUN_IFELSE([AC_LANG_SOURCE([[
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
void foo() { int i=0;}
int main() { void *self, *ptr1, *ptr2; self=dlopen(NULL,RTLD_LAZY);
    if(self) { ptr1=dlsym(self,"foo"); ptr2=dlsym(self,"_foo");
    if(ptr1 && !ptr2) return 0; } return 1; } 
]])],[sasl_cv_dlsym_adds_uscore=yes],[sasl_cv_dlsym_adds_uscore=no],[AC_MSG_WARN(cross-compiler, we'll do our best)])])
	LIBS="$cmu_save_LIBS"
      AC_MSG_RESULT($sasl_cv_dlsym_adds_uscore)

      if test "$sasl_cv_dlsym_adds_uscore" = no; then
        AC_DEFINE(DLSYM_NEEDS_UNDERSCORE, [], [Do we need a leading _ for dlsym?])
      fi
  fi
fi

dnl See if we can provide a default logging function...
AC_CHECK_FUNCS(syslog)

AC_ARG_WITH(saslauthd, AS_HELP_STRING([--with-saslauthd=DIR], [use the saslauthd daemon with state directory DIR (default: /var/state/saslauthd); --without-saslauthd builds without it]),
		with_saslauthd=$withval,
		with_saslauthd=yes)
if test "$with_saslauthd" != no; then
  if test "$with_saslauthd" = yes; then
    with_saslauthd="/var/state/saslauthd"
  fi
  AC_DEFINE(HAVE_SASLAUTHD,[],[Include support for saslauthd?])
  AC_DEFINE_UNQUOTED(PATH_SASLAUTHD_RUNDIR, "$with_saslauthd",
		     [Where do we look for saslauthd's socket?])
fi
AM_CONDITIONAL(SASLAUTHD, test "$with_saslauthd" != no)
AC_MSG_CHECKING(if I should include saslauthd)
AC_MSG_RESULT($with_saslauthd)

AC_ARG_WITH(authdaemond, AS_HELP_STRING([--with-authdaemond=PATH], [use the Courier authdaemond with its socket at PATH; --without-authdaemond builds without it (default: enabled)]),
		with_authdaemon=$withval,
		with_authdaemon=yes)
if test "$with_authdaemon" != no; then
  if test "$with_authdaemon" = yes; then
    with_authdaemon="/dev/null"
  fi
  AC_DEFINE(HAVE_AUTHDAEMON,[],[Include support for Courier's authdaemond?])
  AC_DEFINE_UNQUOTED(PATH_AUTHDAEMON_SOCKET, "$with_authdaemon",
		     [Where do we look for Courier authdaemond's socket?])
fi
AC_MSG_CHECKING(to include Courier authdaemond support)
AC_MSG_RESULT($with_authdaemon)

AC_ARG_WITH(pwcheck,
  AS_HELP_STRING([--with-pwcheck=DIR], [use the deprecated pwcheck daemon with state directory DIR (default: /var/pwcheck)]),
	with_pwcheck=$withval,
	with_pwcheck=no)
if test "$with_pwcheck" != no; then
   if test "$with_pwcheck" = yes; then
     with_pwcheck=/var/pwcheck
   fi
   AC_DEFINE(HAVE_PWCHECK,[],[Include Support for pwcheck daemon?])
   AC_DEFINE_UNQUOTED(PWCHECKDIR, "$with_pwcheck", [Location of pwcheck socket])
   AC_CHECK_FUNC(getspnam,PWCHECKMETH="getspnam",PWCHECKMETH="getpwnam")
   AC_SUBST(PWCHECKMETH)
fi
AM_CONDITIONAL(PWCHECK, test "$with_pwcheck" != no)
AC_MSG_CHECKING(if I should include pwcheck)
AC_MSG_RESULT($with_pwcheck)

AC_ARG_WITH(ipctype, AS_HELP_STRING([--with-ipctype=unix|doors], [IPC for saslauthd (default: unix)]),
       with_ipctype=$withval,
       with_ipctype="unix")
IPCTYPE=$with_ipctype
AC_SUBST(IPCTYPE)
LIB_DOOR=
if test "$with_ipctype" = "doors"; then
   LIB_DOOR="-ldoor"
   AC_DEFINE(USE_DOORS,[],[use the doors IPC API for saslauthd?])
fi
AC_SUBST(LIB_DOOR)

AC_ARG_ENABLE(alwaystrue, AS_HELP_STRING([--enable-alwaystrue], [enable the alwaystrue password verifier (discouraged)]),
		enable_alwaystrue=$enableval,
		enable_alwaystrue=no)
if test "$enable_alwaystrue" = yes; then
  AC_DEFINE(HAVE_ALWAYSTRUE, [], [Enable 'alwaystrue' password verifier?])
fi
AC_MSG_CHECKING(if I should include the alwaystrue verifier)
AC_MSG_RESULT($enable_alwaystrue)

dnl sasl_checkapop support
AC_ARG_ENABLE(checkapop, AS_HELP_STRING([--disable-checkapop], [disable sasl_checkapop]),
  checkapop=$enableval,
  checkapop=yes)

AC_MSG_CHECKING(if we should enable sasl_checkapop)
if test "$checkapop" != no; then
  AC_MSG_RESULT(enabled)
  AC_DEFINE(DO_SASL_CHECKAPOP, [], [should we support sasl_checkapop?])
else
  AC_MSG_RESULT(disabled)
fi

AC_ARG_WITH(crypto,
  AS_HELP_STRING([--with-crypto=openssl|callbacks|cng],
                 [cryptographic backend (default: openssl)]),
  [], [with_crypto=openssl])
AS_CASE([$with_crypto],
  [openssl], [
    CMU_HAVE_OPENSSL
    AC_MSG_CHECKING(for OpenSSL)
    AC_MSG_RESULT($with_openssl)
    AS_IF([test "$with_openssl" = no], [AC_MSG_ERROR([OpenSSL not found])])
    AC_DEFINE([HAVE_OPENSSL], [1], [Use the built-in OpenSSL crypto backend])
    CRYPTO_LIBS="-lcrypto $LIB_RSAREF"
  ],
  [cng], [
    with_openssl=no
    save_LIBS="$LIBS"
    LIBS="$LIBS -lbcrypt"
    AC_LINK_IFELSE([AC_LANG_PROGRAM([[
#include <windows.h>
#include <bcrypt.h>
#ifndef _WIN32
#error Native Windows target required
#endif
#ifndef BCRYPT_SHA256_ALG_HANDLE
#error Windows 10 SDK required
#endif
]], [[
    ULONG length, size;
    return BCryptGetProperty(BCRYPT_SHA256_ALG_HANDLE, BCRYPT_HASH_LENGTH,
                              (PUCHAR)&length, sizeof(length), &size, 0);
]])], [], [AC_MSG_ERROR([CNG requires Windows and the Windows 10 SDK or later])])
    LIBS="$save_LIBS"
    CRYPTO_LIBS=-lbcrypt
    AC_DEFINE([HAVE_CNG], [1], [Use the built-in Windows CNG crypto backend])
    AC_DEFINE([HAVE_SHA512], [1], [Do we have SHA512?])
  ],
  [callbacks], [
    with_openssl=no
    CRYPTO_LIBS=
    AC_DEFINE([HAVE_SHA512], [1], [Do we have SHA512?])
  ],
  [AC_MSG_ERROR([unsupported cryptographic backend: $with_crypto])])
dnl saslauthd's password cache and LDAP verifier still use OpenSSL directly.
AS_IF([test "$with_crypto" != openssl && test "$with_saslauthd" != no],
      [AC_MSG_ERROR([saslauthd requires --with-crypto=openssl; use --without-saslauthd with callbacks or cng])])
AC_SUBST([CRYPTO_LIBS])
AM_CONDITIONAL([HAVE_OPENSSL], [test "$with_crypto" = openssl])
AM_CONDITIONAL([HAVE_CNG], [test "$with_crypto" = cng])

dnl SCRAM
AC_ARG_ENABLE(scram, AS_HELP_STRING([--disable-scram], [disable SCRAM authentication]),
  scram=$enableval,
  scram=yes)

AC_MSG_CHECKING(SCRAM)
if test "$scram" != no; then
  AC_MSG_RESULT(enabled)
  SCRAM_LIBS="$CRYPTO_LIBS"

  SASL_MECHS="$SASL_MECHS libscram.la"
  if test "$enable_static" = yes; then
    SASL_STATIC_SRCS="$SASL_STATIC_SRCS \$(top_srcdir)/plugins/scram.c \$(top_srcdir)/common/saslprep.c"
    SASL_STATIC_OBJS="$SASL_STATIC_OBJS scram.o saslprep.o"
    SASL_STATIC_LIBS="$SASL_STATIC_LIBS $SCRAM_LIBS"
    AC_DEFINE(STATIC_SCRAM, [], [Link SCRAM Statically])
  fi
else
  AC_MSG_RESULT(disabled)
fi

dnl ICU, for SASLprep (RFC 4013) in SCRAM
AC_ARG_WITH(icu, AS_HELP_STRING([--with-icu],
    [use ICU for SASLprep in SCRAM (default: if found)]),
  with_icu=$withval,
  with_icu=auto)

ICU_CFLAGS=
ICU_LIBS=
if test "$scram" != no && test "$with_icu" != no; then
  AC_PATH_TOOL([PKG_CONFIG], [pkg-config])
  if test -n "$PKG_CONFIG" && $PKG_CONFIG --exists icu-uc; then
    ICU_CFLAGS=`$PKG_CONFIG --cflags icu-uc`
    ICU_LIBS=`$PKG_CONFIG --libs icu-uc`
  else
    ICU_LIBS="-licuuc"
  fi

  AC_MSG_CHECKING([for ICU SASLprep])
  icu_save_CPPFLAGS="$CPPFLAGS"
  icu_save_LIBS="$LIBS"
  CPPFLAGS="$CPPFLAGS $ICU_CFLAGS"
  LIBS="$ICU_LIBS $LIBS"
  AC_LINK_IFELSE([AC_LANG_PROGRAM([[#include <unicode/usprep.h>]],
      [[UErrorCode err = U_ZERO_ERROR;
        usprep_close(usprep_openByType(USPREP_RFC4013_SASLPREP, &err));]])],
    [have_icu=yes], [have_icu=no])
  CPPFLAGS="$icu_save_CPPFLAGS"
  LIBS="$icu_save_LIBS"
  AC_MSG_RESULT($have_icu)

  if test "$have_icu" = yes; then
    AC_DEFINE(HAVE_ICU, 1, [Use ICU for SASLprep])
    CPPFLAGS="$CPPFLAGS $ICU_CFLAGS"
    SCRAM_LIBS="$SCRAM_LIBS $ICU_LIBS"
    if test "$enable_static" = yes; then
      SASL_STATIC_LIBS="$SASL_STATIC_LIBS $ICU_LIBS"
    fi
  elif test "$with_icu" = yes; then
    AC_MSG_ERROR([--with-icu was given, but ICU (icu-uc) wasn't found])
  else
    ICU_LIBS=
  fi
fi
if test "$scram" != no && test "$have_icu" != yes; then
  AC_MSG_WARN([Building SCRAM without ICU: the "saslprep" option defaults to "raw", which doesn't SASLprep usernames and passwords as RFC 5802 requires])
fi
AC_SUBST(SCRAM_LIBS)
AM_CONDITIONAL([SCRAM], [test "$scram" != no])

dnl Kerberos based Mechanisms
SASL_GSSAPI_CHK

if test "$gssapi" != "no"; then
  AC_DEFINE(STATIC_GSSAPIV2,[],[Link GSSAPI Statically])
  if test "$gs2" = "yes"; then
    AC_DEFINE(STATIC_GS2,[],[Link GS2 Statically])
  fi
  AC_DEFINE(HAVE_GSSAPI,[],[Include GSSAPI/Kerberos 5 Support])

  mutex_default="no"
  ccache_default="no"
  load_from_default="no"

  AC_CHECK_HEADERS(gssapi.h, [have_gss_header=y])
  AC_CHECK_HEADERS(gssapi/gssapi_ext.h, [have_gss_ext_header=y])
  AC_SEARCH_LIBS(gss_acquire_cred_from, [gssapi_krb5], [have_load_from=t])
  AC_SEARCH_LIBS(gss_store_cred_into, [gssapi_krb5], [have_store_into=t])

  if test x"${have_gss_ext_header}" != x -a x"${have_load_from}" != x; then
     load_from_default="yes"
  fi
  if test x"${have_gss_ext_header}" != x -a x"${have_store_into}" != x; then
     ccache_default="yes"
  fi

  if test "$gss_impl" = "mit"; then
     mutex_default="yes"
  elif test "$gss_impl" = "heimdal"; then
     AC_DEFINE(KRB5_HEIMDAL,[],[Using Heimdal]) 
  fi

  AC_MSG_CHECKING(to use mutexes aroung GSS calls)
  AC_ARG_ENABLE(gss_mutexes, AS_HELP_STRING([--enable-gss-mutexes], [use mutexes around calls to the GSS library (default: yes with MIT Kerberos)]),
                use_gss_mutexes=$enableval,
                use_gss_mutexes=$mutex_default)
  if test $use_gss_mutexes = "yes"; then
     AC_DEFINE(GSS_USE_MUTEXES, [], [should we mutex-wrap calls into the GSS library?])
  fi
  AC_MSG_RESULT($use_gss_mutexes)

  AC_MSG_CHECKING(to use GSS delgation with ccache store)
  AC_ARG_ENABLE(gss_ccache, AS_HELP_STRING([--enable-gss-ccache], [allow delegation of cached credentials (default: yes if the GSS library has gss_store_cred_into)]),
                use_gss_ccache=$enableval,
                use_gss_ccache=$ccache_default)

  if test $use_gss_ccache = "yes"; then
     AC_DEFINE(GSS_USE_CCACHE_STORE, [], [should we allow storage of cached credentials?])
  fi
  AC_MSG_RESULT($use_gss_ccache)

  AC_MSG_CHECKING(to use GSS service keytab loading with gss_acquire_cred_from)
  AC_ARG_ENABLE(gss_load_from, AS_HELP_STRING([--enable-gss-load-from], [load keytabs in a GSSProxy-friendly way (default: yes if the GSS library has gss_acquire_cred_from)]),
                use_gss_load_from=$enableval,
                use_gss_load_from=$load_from_default)

  if test $use_gss_load_from = "yes"; then
     AC_DEFINE(GSS_USE_LOAD_FROM, [], [should we use gss_acquire_cred_from?])
  fi
  AC_MSG_RESULT($use_gss_load_from)
fi

SASL2_CRYPT_CHK

AC_ARG_ENABLE(sia, AS_HELP_STRING([--enable-sia], [enable SIA authentication]),
  sia=$enableval,
  sia=no)
LIB_SIA=""
if test "$sia" != no; then
  if test -f /etc/sia/matrix.conf; then
    AC_DEFINE(HAVE_SIA,[],[Include SIA Support])
    LIB_SIA="-lsecurity -ldb -lm -laud"
  else
    AC_MSG_ERROR([No support for SIA found])
  fi
fi
AC_SUBST(LIB_SIA)

AC_ARG_ENABLE(auth-sasldb, AS_HELP_STRING([--enable-auth-sasldb], [enable the experimental saslauthd sasldb module]),
  authsasldb=$enableval,
  authsasldb=no)
if test "$authsasldb" != no; then
  AC_DEFINE(AUTH_SASLDB,[],[Include SASLdb Support])
  SASL_DB_PATH_CHECK()
  SASL_DB_CHECK()
fi
AM_CONDITIONAL(AUTH_SASLDB, test "$authsasldb" != no)

AC_ARG_ENABLE(httpform, AS_HELP_STRING([--enable-httpform], [enable HTTP form authentication]),
  httpform=$enableval,
  httpform=no)
if test "$httpform" != no; then
  AC_DEFINE(HAVE_HTTPFORM,[],[Include HTTP form Support])
fi

AC_ARG_WITH(pam, AS_HELP_STRING([--with-pam=DIR],[use PAM from DIR; --without-pam builds without it (default: enabled)]),,
	with_pam=yes)
if test "$with_pam" != no; then
  if test -d $with_pam; then
    CPPFLAGS="$CPPFLAGS -I${with_pam}/include"
    LDFLAGS="$LDFLAGS -L${with_pam}/lib"
  fi
  cmu_save_LIBS="$LIBS"
  AC_CHECK_LIB(pam, pam_start, [
  AC_CHECK_HEADER(security/pam_appl.h,,
		  with_pam=no)],
	with_pam=no, $SASL_DL_LIB)
  LIBS="$cmu_save_LIBS"
fi

AC_MSG_CHECKING(for PAM support)
AC_MSG_RESULT($with_pam)
LIB_PAM=""
if test "$with_pam" != no; then
  AC_DEFINE(HAVE_PAM,[],[Support for PAM?])
  LIB_PAM="-lpam"

  dnl Linux-PAM and OpenPAM pass the conversation function const messages;
  dnl Solaris doesn't.  Warnings are errors here, so a mismatch fails.
  AC_CACHE_CHECK([whether the PAM conversation function takes const messages],
    [sasl_cv_pam_conv_const], [
    cmu_saved_werror=$ac_c_werror_flag
    ac_c_werror_flag=yes
    AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[
#include <stddef.h>
#include <security/pam_appl.h>
static int conv(int n, const struct pam_message **m,
                struct pam_response **r, void *d)
{ return n + (m != NULL) + (r != NULL) + (d != NULL); }
      ]], [[
struct pam_conv c;
c.conv = conv;
c.appdata_ptr = NULL;
return c.appdata_ptr != NULL;
      ]])], [sasl_cv_pam_conv_const=yes], [sasl_cv_pam_conv_const=no])
    ac_c_werror_flag=$cmu_saved_werror])
  if test "$sasl_cv_pam_conv_const" = yes; then
    AC_DEFINE(PAM_CONV_CONST, [const],
      [Define to const if the PAM conversation function takes const messages])
  else
    AC_DEFINE(PAM_CONV_CONST, [],
      [Define to const if the PAM conversation function takes const messages])
  fi
fi
AC_SUBST(LIB_PAM)

dnl PLAIN
SASL_PLAIN_CHK

dnl ANONYMOUS
AC_ARG_ENABLE(anon, AS_HELP_STRING([--disable-anon], [disable ANONYMOUS authentication]),
  anon=$enableval,
  anon=yes)

AC_MSG_CHECKING(ANONYMOUS)
if test "$anon" != no; then
  AC_MSG_RESULT(enabled)
  SASL_MECHS="$SASL_MECHS libanonymous.la"
  if test "$enable_static" = yes; then
    SASL_STATIC_OBJS="$SASL_STATIC_OBJS anonymous.o"
    SASL_STATIC_SRCS="$SASL_STATIC_SRCS \$(top_srcdir)/plugins/anonymous.c"
    AC_DEFINE(STATIC_ANONYMOUS, [], [Link ANONYMOUS Statically])
  fi
else
  AC_MSG_RESULT(disabled)
fi

dnl OAUTHBEARER
AC_ARG_ENABLE(oauthbearer,
  AS_HELP_STRING([--disable-oauthbearer], [disable OAUTHBEARER and XOAUTH2 authentication]),
  oauthbearer=$enableval, oauthbearer=yes)

AC_MSG_CHECKING(OAUTHBEARER and XOAUTH2)
if test "$oauthbearer" != no; then
  AC_MSG_RESULT(enabled)
  SASL_MECHS="$SASL_MECHS liboauthbearer.la"
  if test "$enable_static" = yes; then
    SASL_STATIC_OBJS="$SASL_STATIC_OBJS oauthbearer.o"
    SASL_STATIC_SRCS="$SASL_STATIC_SRCS \$(top_srcdir)/plugins/oauthbearer.c"
    AC_DEFINE(STATIC_OAUTHBEARER, [], [Link OAUTHBEARER Statically])
  fi
else
  AC_MSG_RESULT(disabled)
fi

dnl OPAQUE: experimental, so it's only built when asked for
AC_ARG_WITH(opaque, AS_HELP_STRING([--with-opaque],
    [build the experimental OPAQUE mechanism, with libopaque or libsodium]),
  opaque=$withval,
  opaque=no)

dnl --enable-opaque used to turn it on, and was the default
AC_ARG_ENABLE(opaque, AS_HELP_STRING([--enable-opaque], [obsolete; use --with-opaque]), [
  AC_MSG_WARN([--enable-opaque is obsolete; use --with-opaque])
  opaque=$enableval])

test "$opaque" != no && opaque=yes

if test "$opaque" = yes; then
  AC_CHECK_LIB(libopaque, opaque_CreateCredentialRequest, [AC_SUBST([LIB_OPAQUE], ["-lopaque"]) AC_DEFINE([HAVE_LIBOPAQUE], [1],[opaque library])],have_libopaque="no",-lopaque)

  if test "$have_libopaque" = no; then
    AC_CHECK_LIB(sodium, crypto_core_ristretto255_scalar_invert, [AC_SUBST([LIB_SODIUM], ["-lsodium"]) AC_DEFINE([HAVE_LIBSODIUM], [1],[sodium library])],have_sodium="no",-lsodium)
    AC_CHECK_LIB(sodium, crypto_kdf_hkdf_sha512_expand,need_internal_hkdf="no",need_internal_hkdf="yes",-lsodium)

    if test "$have_sodium" = no; then
      AC_MSG_ERROR([--with-opaque needs libopaque or libsodium, and neither was found])
    else
      opaque=internal
    fi
  fi
fi

AM_CONDITIONAL(OPAQUE_INTERNAL,test "$opaque" = internal)
AM_CONDITIONAL(INTERNAL_HKDF,test "$need_internal_hkdf" = yes)
AC_MSG_CHECKING(OPAQUE)
if test "$opaque" != no; then
  if test "$opaque" = internal; then
    AC_MSG_RESULT(internal)
    OPAQUE_LIBS="-lsodium"
    if test "$enable_static" = yes; then
        SASL_STATIC_SRCS="$SASL_STATIC_SRCS \$(top_srcdir)/plugins/opaque.c \$(top_srcdir)/plugins/opaque_impl.c \$(top_srcdir)/plugins/kdf_hkdf_sha512.c"
        SASL_STATIC_OBJS="$SASL_STATIC_OBJS opaque.o opaque_impl.o kdf_hkdf_sha512.o"
        SASL_STATIC_LIBS="$SASL_STATIC_LIBS $OPAQUE_LIBS"
        AC_DEFINE(STATIC_OPAQUE, [], [Link OPAQUE Statically])
    fi
  else
    AC_MSG_RESULT(enabled)
    OPAQUE_LIBS="-lopaque"

    if test "$enable_static" = yes; then
        SASL_STATIC_SRCS="$SASL_STATIC_SRCS \$(top_srcdir)/plugins/opaque.c \$(top_srcdir)/plugins/kdf_hkdf_sha512.c"
        SASL_STATIC_OBJS="$SASL_STATIC_OBJS opaque.o kdf_hkdf_sha512.o"
        SASL_STATIC_LIBS="$SASL_STATIC_LIBS $OPAQUE_LIBS"
        AC_DEFINE(STATIC_OPAQUE, [], [Link OPAQUE Statically])
    fi
  fi
  SASL_MECHS="$SASL_MECHS libopaque.la"
  AC_SUBST(OPAQUE_LIBS)
else
  AC_MSG_RESULT(disabled)
fi

AC_MSG_CHECKING(to include LDAP support)
AC_ARG_WITH(ldap, AS_HELP_STRING([--with-ldap=DIR], [use LDAP from DIR for saslauthd]),
	with_ldap=$withval,
	with_ldap=no)
AC_MSG_RESULT($with_ldap)

if test -d $with_ldap; then
    CPPFLAGS="$CPPFLAGS -I${with_ldap}/include"
    CMU_ADD_LIBPATH(${with_ldap}/lib)
fi

LDAP_LIBS=""
if test "$with_ldap" != no; then
  AC_CHECK_LIB(ldap, ldap_initialize, [ AC_DEFINE(HAVE_LDAP,[],[Support for LDAP?])
                                        LDAP_LIBS="-lldap -llber $CRYPTO_LIBS"
					],,-llber)
fi
AC_SUBST(LDAP_LIBS)


dnl SQL
dnl This flag also changes the requirements of --with-mysql and --with-pgsql
dnl
dnl Desired behavior:
dnl
dnl doesn't require mysql or postgres if --disable-sql is chosen
dnl requires at least one (but not both) if --enable-sql is chosen

AC_ARG_ENABLE(sql, AS_HELP_STRING([--enable-sql], [enable the SQL auxprop plugin]),
  sql=$enableval,
  sql=no)

AC_MSG_CHECKING(SQL)
if test "$sql" != no; then
  AC_MSG_RESULT(enabled)
  SASL_MECHS="$SASL_MECHS libsql.la"
  if test "$enable_static" = yes; then
    SASL_STATIC_SRCS="$SASL_STATIC_SRCS \$(top_srcdir)/plugins/sql.c"
    SASL_STATIC_OBJS="$SASL_STATIC_OBJS sql.o"
    AC_DEFINE(STATIC_SQL,[],[Link SQL plugin statically])
  fi
else
  AC_MSG_RESULT(disabled)
fi

dnl MySQL
AC_ARG_WITH(mysql, AS_HELP_STRING([--with-mysql=PATH], [use MySQL from PATH]),
  with_mysql=$withval,
  with_mysql=$sql)

# find location of library 
# presuming if one given then correct
if test "${with_mysql}" = "yes"; then
  with_mysql=notfound
  for mysqlloc in lib/mysql lib mysql/lib
  do
    if test -f ${prefix}/${mysqlloc}/libmysqlclient.a; then
      with_mysql="${prefix}"
      break
    elif test -f /usr/local/${mysqlloc}/libmysqlclient.a; then
      with_mysql="/usr/local"
      break
    elif test -f /usr/${mysqlloc}/libmysqlclient.a; then
      with_mysql="/usr"
      break
    fi
  done
fi

LIB_MYSQL=""

dnl Prefer mysql_config, which MySQL and MariaDB both ship: it knows the
dnl include directory and the extra libraries, such as -lz, that a
dnl static libmysqlclient needs.
MYSQL_CONFIG=
case "$with_mysql" in
    no) ;;
    notfound) AC_PATH_PROG(MYSQL_CONFIG, mysql_config) ;;
    *) if test -x "$with_mysql/bin/mysql_config"; then
           MYSQL_CONFIG="$with_mysql/bin/mysql_config"
       fi ;;
esac

if test -n "$MYSQL_CONFIG"; then
     LIB_MYSQL=`$MYSQL_CONFIG --libs`
     save_CPPFLAGS=$CPPFLAGS
     save_LIBS=$LIBS
     CPPFLAGS="$CPPFLAGS `$MYSQL_CONFIG --include`"
     LIBS="$LIB_MYSQL $LIBS"
     AC_CHECK_FUNC(mysql_select_db,
           AC_DEFINE(HAVE_MYSQL, [], [Do we have mysql support?]),
           [AC_MSG_WARN(MySQL library from $MYSQL_CONFIG does not work)
            CPPFLAGS=$save_CPPFLAGS
            LIB_MYSQL=""
            with_mysql=no])
     LIBS=$save_LIBS
else
case "$with_mysql" in
    no) true;;
    notfound)
     save_LDFLAGS=$LDFLAGS
     LIB_MYSQL="-lmysqlclient"
     LDFLAGS="$LDFLAGS $LIB_MYSQL"
     AC_CHECK_LIB(mysqlclient, mysql_select_db,
           AC_DEFINE(HAVE_MYSQL, [], [Do we have mysql support?]),
           [AC_MSG_WARN(MySQL library mysqlclient does not work)
            with_mysql=no])
     LDFLAGS=$save_LDFLAGS
     ;;
    *)
     if test -d ${with_mysql}/lib/mysql; then
	CMU_ADD_LIBPATH_TO(${with_mysql}/lib/mysql, LIB_MYSQL)
     elif test -d ${with_mysql}/mysql/lib; then
	CMU_ADD_LIBPATH_TO(${with_mysql}/mysql/lib, LIB_MYSQL)
     elif test -d ${with_mysql}/lib; then
	CMU_ADD_LIBPATH_TO(${with_mysql}/lib, LIB_MYSQL)
     else
	CMU_ADD_LIBPATH_TO(${with_mysql}, LIB_MYSQL)
     fi

     LIB_MYSQL_DIR=$LIB_MYSQL
     LIB_MYSQL="$LIB_MYSQL -lmysqlclient"

     if test -d ${with_mysql}/include/mysql; then
         CPPFLAGS="${CPPFLAGS} -I${with_mysql}/include/mysql"
     elif test -d ${with_mysql}/mysql/include; then
         CPPFLAGS="${CPPFLAGS} -I${with_mysql}/mysql/include"
     elif test -d ${with_mysql}/include; then
         CPPFLAGS="${CPPFLAGS} -I${with_mysql}/include"
     elif test -d ${prefix}/include/mysql; then
         CPPFLAGS="${CPPFLAGS} -I${prefix}/include/mysql"
     else
         CPPFLAGS="${CPPFLAGS} -I${with_mysql}"
     fi

       save_LDFLAGS=$LDFLAGS
       LDFLAGS="$LDFLAGS $LIB_MYSQL_DIR"
       AC_CHECK_LIB(mysqlclient, mysql_select_db,
	   AC_DEFINE(HAVE_MYSQL, [], [Do we have mysql support?]),
           [AC_MSG_WARN(MySQL library mysqlclient does not work)
	    with_mysql=no])
       LDFLAGS=$save_LDFLAGS;;
         
esac
fi
AC_SUBST(LIB_MYSQL)

dnl PgSQL
AC_ARG_WITH(pgsql, AS_HELP_STRING([--with-pgsql=PATH], [use PostgreSQL from PATH]),
  with_pgsql=$withval,
  with_pgsql=$sql)

# find location of library 
# presuing if one given then correct
if test "${with_pgsql}" = "yes"; then
  with_pgsql=notfound
  for pgsqlloc in lib/pgsql lib pgsql/lib
  do
    if test -f ${prefix}/${pgsqlloc}/libpq.a; then
      with_pgsql="${prefix}"
      break
    elif test -f /usr/local/${pgsqlloc}/libpq.a; then
      with_pgsql="/usr/local"
      break
    elif test -f /usr/${pgsqlloc}/libpq.a; then
      with_pgsql="/usr"
      break
    fi
  done
fi

LIB_PGSQL=""

case "$with_pgsql" in
    no) true;;
    notfound)
     LIB_PGSQL="-lpq"
     # CPPFLAGS="${CPPFLAGS} -I`pg_config --includedir`"
     save_LDFLAGS=$LDFLAGS
     LDFLAGS="$LDFLAGS $LIB_PGSQL"
     AC_CHECK_LIB(pq, PQsetdbLogin, AC_DEFINE(HAVE_PGSQL,[],
         [Do we have Postgres support?]),
         [AC_MSG_WARN(PostgreSQL Library pq does not work)
          with_pgsql=no])
     LDFLAGS=$save_LDFLAGS
     ;;
    *)
     if test -d ${with_pgsql}/lib/pgsql; then
	CMU_ADD_LIBPATH_TO(${with_pgsql}/lib/pgsql, LIB_PGSQL)
     elif test -d ${with_pgsql}/pgsql/lib; then
	CMU_ADD_LIBPATH_TO(${with_pgsql}/pgsql/lib, LIB_PGSQL)
     elif test -d ${with_pgsql}/lib; then
	CMU_ADD_LIBPATH_TO(${with_pgsql}/lib, LIB_PGSQL)
     else
	CMU_ADD_LIBPATH_TO(${with_pgsql}, LIB_PGSQL)
     fi

     LIB_PGSQL_DIR=$LIB_PGSQL
     LIB_PGSQL="$LIB_PGSQL -lpq"

     if test -d ${with_pgsql}/include/pgsql; then
         CPPFLAGS="${CPPFLAGS} -I${with_pgsql}/include/pgsql"
     elif test -d ${with_pgsql}/pgsql/include; then
         CPPFLAGS="${CPPFLAGS} -I${with_pgsql}/pgsql/include"
     elif test -d ${with_pgsql}/include; then
         CPPFLAGS="${CPPFLAGS} -I${with_pgsql}/include"
     elif test -d ${prefix}/include; then
         CPPFLAGS="${CPPFLAGS} -I${prefix}/include"
     else
         CPPFLAGS="${CPPFLAGS} -I${with_pgsql}"
     fi


       save_LDFLAGS=$LDFLAGS
       LDFLAGS="$LDFLAGS $LIB_PGSQL_DIR"
       AC_CHECK_LIB(pq, PQsetdbLogin, AC_DEFINE(HAVE_PGSQL,[],
	   [Do we have Postgres support?]),
           [AC_MSG_WARN(PostgreSQL Library pq does not work)
	    with_pgsql=no])
       LDFLAGS=$save_LDFLAGS;;
         
esac
AC_SUBST(LIB_PGSQL)

dnl SQLite
AC_ARG_WITH(sqlite, AS_HELP_STRING([--with-sqlite=PATH], [use SQLite from PATH]),
  with_sqlite=$withval,
  with_sqlite=$sql)

# find location of library
# presuing if one given then correct
if test "${with_sqlite}" = "yes"; then
  with_sqlite=notfound
  for sqliteloc in lib
  do
    if test -f ${prefix}/${sqliteloc}/libsqlite.a; then
      with_sqlite="${prefix}"
      break
    elif test -f /usr/local/${sqliteloc}/libsqlite.a; then
      with_sqlite="/usr/local"
      break
    elif test -f /usr/${sqliteloc}/libsqlite.a; then
      with_sqlite="/usr"
      break
    fi
  done
fi

LIB_SQLITE=""

case "$with_sqlite" in
    no) true;;
    notfound) AC_MSG_WARN(SQLite Library not found); true;;
    *)
     if test -d ${with_sqlite}/lib; then
         CMU_ADD_LIBPATH_TO(${with_sqlite}/lib, LIB_SQLITE)
     else
         CMU_ADD_LIBPATH_TO(${with_sqlite}, LIB_SQLITE)
     fi

     LIB_SQLITE_DIR=$LIB_SQLITE
     LIB_SQLITE="$LIB_SQLITE -lsqlite"

     if test -d ${with_sqlite}/include; then
         CPPFLAGS="${CPPFLAGS} -I${with_sqlite}/include"
     else
         CPPFLAGS="${CPPFLAGS} -I${with_sqlite}"
     fi
       AC_CHECK_LIB(sqlite, sqlite_open, AC_DEFINE(HAVE_SQLITE,[],
	   [Do we have SQLite support?]),
           [AC_MSG_WARN(SQLite Library sqlite does not work)
	    with_sqlite=no], $LIB_SQLITE_DIR);;

esac
AC_SUBST(LIB_SQLITE)

dnl SQLite3
AC_ARG_WITH(sqlite3, AS_HELP_STRING([--with-sqlite3=PATH], [use SQLite3 from PATH]),
  with_sqlite3=$withval,
  with_sqlite3=$sql)

# find location of library
# we assume that if one given then it is correct
if test "${with_sqlite3}" = "yes"; then
  with_sqlite3=notfound
  for sqlite3loc in lib
  do
    if test -f ${prefix}/${sqlite3loc}/libsqlite3.a; then
      with_sqlite3="${prefix}"
      break
    elif test -f /usr/local/${sqlite3loc}/libsqlite3.a; then
      with_sqlite3="/usr/local"
      break
    elif test -f /usr/${sqlite3loc}/libsqlite3.a; then
      with_sqlite3="/usr"
      break
    fi
  done
fi

LIB_SQLITE3=""

case "$with_sqlite3" in
    no) true;;
    notfound) AC_MSG_WARN(SQLite3 Library not found); true;;
    *)
     if test -d ${with_sqlite3}/lib; then
         CMU_ADD_LIBPATH_TO(${with_sqlite3}/lib, LIB_SQLITE3)
     else
         CMU_ADD_LIBPATH_TO(${with_sqlite3}, LIB_SQLITE3)
     fi

     LIB_SQLITE3_DIR=$LIB_SQLITE3
     LIB_SQLITE3="$LIB_SQLITE3 -lsqlite3"

     if test -d ${with_sqlite3}/include; then
         CPPFLAGS="${CPPFLAGS} -I${with_sqlite3}/include"
     else
         CPPFLAGS="${CPPFLAGS} -I${with_sqlite3}"
     fi
       AC_CHECK_LIB(sqlite3, sqlite3_open, AC_DEFINE(HAVE_SQLITE3,[],
	   [Do we have SQLite3 support?]),
           [AC_MSG_WARN(SQLite3 Library sqlite3 does not work)
	    with_sqlite3=no], $LIB_SQLITE3_DIR);;

esac
AC_SUBST(LIB_SQLITE3)

if test "$sql" != no -a "$enable_static" = yes; then
  SASL_STATIC_LIBS="$SASL_STATIC_LIBS $LIB_MYSQL $LIB_PGSQL $LIB_SQLITE $LIB_SQLITE3"
fi

if test "$sql" = yes -a "$with_pgsql" = no -a "$with_mysql" = no -a "$with_sqlite" = no -a "$with_sqlite3" = no; then
    AC_MSG_ERROR([--enable-sql chosen but neither Postgres nor MySQL nor SQLite nor SQLite3 found])
fi

if test "$enable_shared" = yes; then
	AC_DEFINE(DO_DLOPEN,[],[Should we build a shared plugin (via dlopen) library?])
fi
AM_CONDITIONAL(SASL_SHARED, test "$enable_shared" = yes)

dnl LDAPDB
AC_ARG_ENABLE(ldapdb, AS_HELP_STRING([--enable-ldapdb], [enable the LDAPDB plugin]),
  ldapdb=$enableval,
  ldapdb=no)
AC_MSG_CHECKING(LDAPDB)
if test "$ldapdb" != no; then
    AC_MSG_RESULT(enabled)

    if test "$with_ldap" = no; then
        AC_MSG_ERROR([Cannot enable LDAPDB plugin: You need to specify --with-ldap])
    fi

    save_CPPFLAGS=$CPPFLAGS
    save_LDFLAGS=$LDFLAGS

    if test -d $with_ldap; then
        CPPFLAGS="${CPPFLAGS} -I${with_ldap}/include"
        CMU_ADD_LIBPATH(${with_ldap}/lib)
    fi

    AC_CHECK_HEADERS(ldap.h lber.h)

    if test $ac_cv_header_ldap_h = yes -a $ac_cv_header_lber_h = yes; then
        CMU_OPENLDAP_API

        if test "$cmu_cv_openldap_api" = yes; then
            AC_CHECK_LIB(ldap, ldap_initialize, [ cmu_link_openldap="-lldap -llber" ], [ cmu_link_openldap=no ],-llber)
        fi
    fi

    if test "$cmu_cv_openldap_api" = no -o "$cmu_link_openldap" = no; then
        AC_MSG_ERROR([Cannot enable LDAPDB plugin: Could not locate OpenLDAP])
    else
        CMU_OPENLDAP_COMPAT

        if test "$cmu_cv_openldap_compat" = no; then
            AC_MSG_ERROR([Cannot enable LDAPDB plugin: OpenLDAP library located but incompatible])
        else
            LIB_LDAP=$cmu_link_openldap
            AC_SUBST(LIB_LDAP)

            SASL_MECHS="$SASL_MECHS libldapdb.la"
            if test "$enable_static" = yes; then
                SASL_STATIC_SRCS="$SASL_STATIC_SRCS \$(top_srcdir)/plugins/ldapdb.c"
                SASL_STATIC_OBJS="$SASL_STATIC_OBJS ldapdb.o"
                SASL_STATIC_LIBS="$SASL_STATIC_LIBS $LIB_LDAP"
                AC_DEFINE(STATIC_LDAPDB,[],[Link ldapdb plugin Statically])
            fi
        fi
    fi

    if test "$cmu_cv_openldap_compat" != yes; then
        CPPFLAGS=$save_CPPFLAGS
        LDFLAGS=$save_LDFLAGS
    fi
else
    AC_MSG_RESULT(disabled)
fi

AC_SUBST(SASL_MECHS)
AC_SUBST(SASL_STATIC_SRCS)
AC_SUBST(SASL_STATIC_OBJS)
dnl The static plugins are compiled with libtool, so that they get its PIC
dnl flags when configured --with-pic; it leaves the objects we archive.
SASL_STATIC_LTOBJS=
for o in $SASL_STATIC_OBJS; do
  SASL_STATIC_LTOBJS="$SASL_STATIC_LTOBJS ${o%.o}.lo"
done
AC_SUBST(SASL_STATIC_LTOBJS)
AC_SUBST(SASL_STATIC_LIBS)

AC_ARG_WITH(plugindir, AS_HELP_STRING([--with-plugindir=DIR], [find plugins in DIR (default: LIBDIR/sasl2)]),
  plugindir=$withval,
  plugindir='${libdir}/sasl2')
AC_SUBST(plugindir)

AC_ARG_WITH(configdir, AS_HELP_STRING([--with-configdir=DIR], [find config files in DIR (default: PLUGINDIR:SYSCONFDIR/sasl2)]),
  configdir=$withval,
  configdir='${plugindir}:${sysconfdir}/sasl2')
AC_SUBST(configdir)

building_for_macosx=no
case "$host_os" in
        darwin*)
AC_ARG_ENABLE(macos-framework, AS_HELP_STRING([--disable-macos-framework], [don't build and install a SASL2 framework to replace macOS's]),building_for_macosx=$enableval,building_for_macosx=yes)
        ;;
esac
AM_CONDITIONAL(MACOSX, test "$building_for_macosx" = yes)
AM_CONDITIONAL(WINDOWS, test "$host_os" = "mingw32")
if test "$host_os" = "mingw32"; then
   AC_DEFINE(HAVE_WINSOCK2, 1, [define if you have winsock2])
   ac_cv_func_socket=yes
   ac_cv_func_select=yes
   ac_cv_func_closesocket=yes
   ac_cv_func_gethostname=yes
   LIB_SOCKET="$LIB_SOCKET -lws2_32"
fi

dnl dmalloc tests
AC_MSG_CHECKING(for dmalloc library)
AC_ARG_WITH(dmalloc, AS_HELP_STRING([--with-dmalloc=DIR], [use dmalloc from DIR in the test applications]),
	with_dmalloc=$withval,
	with_dmalloc=no)

DMALLOC_LIBS=""

if test "$with_dmalloc" != "no"; then
   if test "$with_dmalloc" = "yes"; then
	with_dmalloc="/usr/local"
   fi

   if test -r "$with_dmalloc/libdmalloc.a"; then
	DMALLOC_LIBS="$with_dmalloc/libdmalloc.a"
	AC_DEFINE(WITH_DMALLOC,[],[Linking against dmalloc?])
	AC_MSG_RESULT(yes)
   elif test -r "$with_dmalloc/lib/libdmalloc.a"; then
	DMALLOC_LIBS="$with_dmalloc/lib/libdmalloc.a"
	AC_DEFINE(WITH_DMALLOC,[],[Linking against dmalloc?])
	AC_MSG_RESULT(yes)
   else
	AC_MSG_ERROR(cannot find dmalloc library, please check your installation.)
   fi
else
   AC_MSG_RESULT(no)
fi

AC_SUBST(DMALLOC_LIBS)

dnl sfio tests
AC_MSG_CHECKING(for sfio library)
AC_ARG_WITH(sfio, AS_HELP_STRING([--with-sfio=DIR], [use SFIO from DIR for smtptest and libsfsasl]),
	with_sfio=$withval,
	with_sfio=no)

if test "$with_sfio" != "no"; then
   if test "$with_sfio" = "yes"; then
	with_sfio="/usr/local"
   fi

   AC_DEFUN([SFIO_INC_CHK],
	[if test -r "$with_sfio$1/sfio.h"; then SFIO_DIR=$with_sfio;
					      SFIO_INC_DIR=$with_sfio$1])

   AC_DEFUN([SFIO_LIB_CHK],[
		str="$SFIO_DIR/$1/libsfio.*"
		for i in `echo $str`; do
			if test -r $i; then
				SFIO_LIBDIR=$SFIO_DIR/$1
				break 2
			fi
		done
		])

   SFIO_INC_CHK()
   el[]SFIO_INC_CHK(/include)
   el[]SFIO_INC_CHK(/include/sfio)
   fi

   if test -z "$SFIO_DIR"; then
	AC_MSG_ERROR(Cannot find sfio.h, Please check your SFIO installation.)
   fi

   SFIO_LIB_CHK(lib)
   SFIO_LIB_CHK(lib/sfio)

   if test -z "$SFIO_LIBDIR"; then
	AC_MSG_ERROR(Cannot find sfio library, Please check your SFIO installation.)
   fi

   SFIO_INC_FLAGS="-I$SFIO_INC_DIR"
   SFIO_LIB_FLAGS="-L$SFIO_LIBDIR -lsfio"
   SMTPTEST_PROGRAM="smtptest"
   SASL_UTIL_LIBS_EXTRA=libsfsasl2.la
   SASL_UTIL_HEADERS_EXTRA=sfsasl.h

   AC_MSG_RESULT(yes)
else
   AC_MSG_RESULT(no)
   SFIO_INC_FLAGS=""
   SFIO_LIB_FLAGS=""
   SMTPTEST_PROGRAM=""
   SASL_UTIL_LIBS_EXTRA=""
   SASL_UTIL_HEADERS_EXTRA=""
fi

AC_SUBST(SFIO_INC_FLAGS)
AC_SUBST(SFIO_LIB_FLAGS)
AC_SUBST(SMTPTEST_PROGRAM)
AC_SUBST(SASL_UTIL_LIBS_EXTRA)
AC_SUBST(SASL_UTIL_HEADERS_EXTRA)

dnl check for getsubopt
sasl_cv_getsubopt=no
AC_CHECK_FUNC(getsubopt, [AC_DEFINE(HAVE_GETSUBOPT,[],
	[do we have getsubopt()?])], [sasl_cv_getsubopt=yes])
if test $sasl_cv_getsubopt = yes; then
	AC_LIBOBJ(getsubopt)
	GETSUBOPT="getsubopt.lo"
fi
AC_SUBST(GETSUBOPT)

dnl Check for snprintf
sasl_cv_snprintf=no
SNPRINTFOBJS=""
LTSNPRINTFOBJS=""
AC_CHECK_FUNC(snprintf, [AC_DEFINE(HAVE_SNPRINTF,[],[Does the system have snprintf()?])], [sasl_cv_snprintf=yes])
AC_CHECK_FUNC(vsnprintf, [AC_DEFINE(HAVE_VSNPRINTF,[],[Does the system have vsnprintf()?])], [sasl_cv_snprintf=yes])
if test $sasl_cv_snprintf = yes; then
       AC_LIBOBJ(snprintf)
       SNPRINTFOBJS="snprintf.o"
       LTSNPRINTFOBJS="snprintf.lo"
fi
AC_SUBST(SNPRINTFOBJS)
AC_SUBST(LTSNPRINTFOBJS)

dnl do we need to link in -lresolv?
AC_CHECK_LIB(resolv, inet_aton)

dnl getaddrinfo() and getnameinfo() are required: the old replacements
dnl weren't thread-safe (#171).  Windows declares them in ws2tcpip.h.
AC_CACHE_CHECK([for getaddrinfo and getnameinfo], [sasl_cv_have_getaddrinfo], [
    sasl_save_LIBS=$LIBS
    LIBS="$LIBS $LIB_SOCKET"
    AC_LINK_IFELSE([AC_LANG_PROGRAM([[
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#endif
]], [[
struct addrinfo *ai = 0;
char host[64];
(void) getaddrinfo("localhost", 0, 0, &ai);
freeaddrinfo(ai);
(void) gai_strerror(0);
return getnameinfo(0, 0, host, sizeof(host), 0, 0, 0);
]])], [sasl_cv_have_getaddrinfo=yes], [sasl_cv_have_getaddrinfo=no])
    LIBS=$sasl_save_LIBS])
if test "$sasl_cv_have_getaddrinfo" != yes; then
    AC_MSG_ERROR([getaddrinfo() and getnameinfo() are required])
fi

dnl check for getpwnam
sasl_cv_getpwnam=no
AC_CHECK_FUNC(getpwnam, [AC_DEFINE(HAVE_GETPWNAM,[1],
	[do we have getpwnam()?])], [sasl_cv_getpwnam=yes])
AC_SUBST(GETPWNAM)

dnl check for getuid
sasl_cv_getuid=no
AC_CHECK_FUNC(getuid, [AC_DEFINE(HAVE_GETUID,[],
	[do we have getuid()?])], [sasl_cv_getuid=yes])
AC_SUBST(GETUID)

dnl check for getlogin_r
sasl_cv_getlogin_r=no
AC_CHECK_FUNC(getlogin_r, [AC_DEFINE(HAVE_GETLOGIN_R,[],
	[do we have getlogin_r()?])], [sasl_cv_getlogin_r=yes])
AC_SUBST(GETLOGIN_R)

dnl check for getpid
sasl_cv_getpid=no
AC_CHECK_FUNC(getpid, [AC_DEFINE(HAVE_GETPID,[],
	[do we have getpid()?])], [sasl_cv_getpid=yes])
AC_SUBST(GETPID)

dnl check for strndup, getline
AC_REPLACE_FUNCS([strndup getline])

LTLIBOBJS=`echo "$LIB@&t@OBJS" | sed 's,\.[[^.]]* ,.lo ,g;s,\.[[^.]]*$,.lo,'`
AM_CONDITIONAL(BUILD_LIBOBJ, test "$LTLIBOBJS" != "")
AC_SUBST(LTLIBOBJS)
# saslauthd links the same replacement objects from lib/.  Prefix them
# here: $(addprefix) is GNU make only.
SASLAUTHD_LTLIBOBJS=
for sasl_obj in $LTLIBOBJS; do
  SASLAUTHD_LTLIBOBJS="$SASLAUTHD_LTLIBOBJS \${top_srcdir}/lib/$sasl_obj"
done
AC_SUBST(SASLAUTHD_LTLIBOBJS)

AC_C_CONST
AC_C_INLINE
AC_TYPE_MODE_T
AC_TYPE_PID_T

AC_CHECK_HEADERS_ONCE([sys/time.h])

AC_HEADER_DIRENT
AC_HEADER_SYS_WAIT
AC_CHECK_HEADERS(crypt.h dlfcn.h fcntl.h limits.h malloc.h paths.h strings.h sys/file.h sys/time.h syslog.h time.h unistd.h inttypes.h sys/uio.h sys/param.h sysexits.h stdarg.h varargs.h krb5.h netinet/in.h netdb.h sys/un.h string.h termios.h getopt.h arpa/inet.h sys/socket.h sys/random.h)

IPv6_CHECK_SS_FAMILY()
IPv6_CHECK_SA_LEN()
IPv6_CHECK_SOCKLEN_T()

#AC_FUNC_MEMCMP
#AC_FUNC_VPRINTF
AC_CHECK_FUNCS(gethostname getdomainname getpwnam getspnam gettimeofday inet_aton memcpy memmem mkdir select socket strchr strdup strerror strspn strstr strtol jrand48 getpassphrase asprintf strlcat strlcpy getrandom arc4random_buf)

if test $ac_cv_func_getspnam = yes; then
	AC_MSG_CHECKING(if getpwnam_r/getspnam_r take 5 arguments)
	AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[
#include <sys/types.h>
#include <pwd.h>
#include <shadow.h>
		]], [[
struct passwd *pw;
struct passwd pwbuf;
char pwdata[512];
(void) getpwnam_r("bin", &pwbuf, pwdata, sizeof(pwdata), &pw);
		]])],[AC_MSG_RESULT(yes)
		 AC_DEFINE(GETXXNAM_R_5ARG, 1,
			[Define if your getpwnam_r()/getspnam_r()
			functions take 5 arguments])],[AC_MSG_RESULT(no)
	])

	dnl Solaris has a POSIX getpwnam_r() but only a 4-argument getspnam_r().
	AC_MSG_CHECKING(if getspnam_r takes 5 arguments)
	AC_COMPILE_IFELSE([AC_LANG_PROGRAM([[
#include <shadow.h>
		]], [[
struct spwd *sp;
struct spwd spbuf;
char spdata[512];
(void) getspnam_r("bin", &spbuf, spdata, sizeof(spdata), &sp);
		]])],[AC_MSG_RESULT(yes)
		 AC_DEFINE(GETSPNAM_R_5ARG, 1,
			[Define if your getspnam_r() function takes 5 arguments])],
		[AC_MSG_RESULT(no)
	])
fi

dnl crypt_r() is glibc's; elsewhere (Solaris) crypt() is thread-safe.
cmu_saved_LIBS=$LIBS
LIBS="$LIBS $LIB_CRYPT"
AC_CHECK_FUNCS(crypt_r)
LIBS=$cmu_saved_LIBS

if test $enable_cmulocal = yes; then
    AC_MSG_WARN(enabling CMU local kludges)
    AC_DEFINE(KRB4_IGNORE_IP_ADDRESS,[],[Ignore IP Address in Kerberos 4 tickets?])
    AC_DEFINE_UNQUOTED(PREFER_MECH, "KERBEROS_V4", [Force a preferred mechanism])
fi

AC_EGREP_HEADER(sockaddr_storage, sys/socket.h, [
		AC_DEFINE(HAVE_STRUCT_SOCKADDR_STORAGE,[],[Do we have struct sockaddr_stroage?])])

AC_SUBST(DIRS)

dnl documentation generation (sphinx, perl2rst)
AC_ARG_VAR(SPHINX_BUILD, [Location of sphinx-build])
AC_ARG_WITH([sphinx-build],
            AS_HELP_STRING([--with-sphinx-build=PATH], [use sphinx-build from PATH; --without-sphinx-build skips the docs (default: search PATH)]),
            [with_sphinx_build=$withval],
            [with_sphinx_build=yes])
AS_CASE([$with_sphinx_build],
        [yes],  [AC_PATH_PROG(SPHINX_BUILD, sphinx-build)],
        [no],   [SPHINX_BUILD=''],
        [*],    [AC_PATH_PROG(SPHINX_BUILD, sphinx-build, [], [$with_sphinx_build])])
AS_IF([test -z "$SPHINX_BUILD"],
      [AC_MSG_WARN([No sphinx-build, won't be able to regenerate docs])])
AC_SUBST([SPHINX_BUILD])
AX_PROG_PERL_MODULES([Pod::POM::View::Restructured],[have_ppvr=yes],[AC_MSG_WARN([No Pod::POM::View::Restructured, won't be able to regenerate docs])])
AM_CONDITIONAL([HAVE_SPHINX_BUILD], [ test -n "$SPHINX_BUILD" -a x"$have_ppvr" = xyes])


AH_TOP([
/* acconfig.h - autoheader configuration input */
/* 
 * Copyright (c) 1998-2003 Carnegie Mellon University.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer. 
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in
 *    the documentation and/or other materials provided with the
 *    distribution.
 *
 * 3. The name "Carnegie Mellon University" must not be used to
 *    endorse or promote products derived from this software without
 *    prior written permission. For permission or any other legal
 *    details, please contact  
 *      Office of Technology Transfer
 *      Carnegie Mellon University
 *      5000 Forbes Avenue
 *      Pittsburgh, PA  15213-3890
 *      (412) 268-4387, fax: (412) 268-7395
 *      tech-transfer@andrew.cmu.edu
 *
 * 4. Redistributions of any form whatsoever must retain the following
 *    acknowledgment:
 *    "This product includes software developed by Computing Services
 *     at Carnegie Mellon University (http://www.cmu.edu/computing/)."
 *
 * CARNEGIE MELLON UNIVERSITY DISCLAIMS ALL WARRANTIES WITH REGARD TO
 * THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS, IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
 * FOR ANY SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
 * AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
 * OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#ifndef CONFIG_H
#define CONFIG_H
])

AH_BOTTOM([

#define RETSIGTYPE void

/* Create a struct iovec if we need one */
#if !defined(_WIN32)
#if !defined(HAVE_SYS_UIO_H)
/* (win32 is handled in sasl.h) */
struct iovec {
    char *iov_base;
    long iov_len;
};
#else
#include <sys/types.h>
#ifdef HAVE_SYS_UIO_H
#include <sys/uio.h>
#endif /* HAVE_SYS_UIO_H */
#endif
#endif

/* location of the random number generator */
#ifdef DEV_RANDOM
#undef DEV_RANDOM
#endif
#define DEV_RANDOM SASL_DEV_RANDOM

/* if we've got krb_get_err_txt, we might as well use it;
   especially since krb_err_txt isn't in some newer distributions
   (MIT Kerb for Mac 4 being a notable example). If we don't have
   it, we fall back to the krb_err_txt array */
#ifdef HAVE_KRB_GET_ERR_TEXT
#define get_krb_err_txt krb_get_err_text
#else
#define get_krb_err_txt(X) (krb_err_txt[(X)])
#endif

/* Make Solaris happy... */
#ifndef __EXTENSIONS__
#define __EXTENSIONS__
#endif

/* Make Linux happy... */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif


#include <stdlib.h>
#include <sys/types.h>
#ifndef WIN32
# ifdef HAVE_SYS_SOCKET_H
# include <sys/socket.h>
# endif /* HAVE_SYS_SOCKET_H */
# include <netdb.h>
# ifdef HAVE_NETINET_IN_H
# include <netinet/in.h>
# endif /* HAVE_NETINET_IN_H */
# ifdef HAVE_SYS_PARAM_H
#  include <sys/param.h>
# endif
#else /* WIN32 */
# include <winsock2.h>
# include <ws2tcpip.h>
#endif /* WIN32 */
#include <string.h>

#ifndef HAVE_SOCKLEN_T
typedef unsigned int socklen_t;
#endif /* HAVE_SOCKLEN_T */

#if !defined(HAVE_STRUCT_SOCKADDR_STORAGE) && !defined(WIN32)
#define	_SS_MAXSIZE	128	/* Implementation specific max size */
#define	_SS_PADSIZE	(_SS_MAXSIZE - sizeof (struct sockaddr))

struct sockaddr_storage {
	struct	sockaddr ss_sa;
	char		__ss_pad2[_SS_PADSIZE];
};
# define ss_family ss_sa.sa_family
#endif /* !HAVE_STRUCT_SOCKADDR_STORAGE */

#ifndef AF_INET6
/* Define it to something that should never appear */
#define	AF_INET6	AF_MAX
#endif

#ifndef HAVE_SYSEXITS_H
#include "exits.h"
#else
#include "sysexits.h"
#endif

/* Get the correct time.h */
#if TIME_WITH_SYS_TIME
# include <sys/time.h>
# include <time.h>
#else
# if HAVE_SYS_TIME_H
#  include <sys/time.h>
# else
#  include <time.h>
# endif
#endif

#ifndef HIER_DELIMITER
#define HIER_DELIMITER '/'
#endif

#ifdef WIN32
#define SASL_ROOT_KEY "SOFTWARE\\Project Cyrus\\SASL Library"
#define SASL_PLUGIN_PATH_ATTR "PluginDir"
#define SASL_CONF_PATH_ATTR "ConfDir"
#define SASL_DB_PATH_ATTR "SaslDBName"

#include <windows.h>
inline static unsigned int sleep(unsigned int seconds) {
       Sleep(seconds * 1000);
       return 0;
}
#else
#define SASL_ROOT_KEY         NULL
#define SASL_PLUGIN_PATH_ATTR "SASL_PLUGINDIR"
#define SASL_CONF_PATH_ATTR   "SASL_CONFDIR"
#define SASL_DB_PATH_ATTR     "SASL_DBNAME"
#endif

/* handy string manipulation functions */
#ifndef HAVE_STRLCPY
extern size_t saslauthd_strlcpy(char *dst, const char *src, size_t len);
#define strlcpy(x,y,z) saslauthd_strlcpy((x),(y),(z))
#endif
#ifndef HAVE_STRLCAT
extern size_t saslauthd_strlcat(char *dst, const char *src, size_t len);
#define strlcat(x,y,z) saslauthd_strlcat((x),(y),(z))
#endif
#ifndef HAVE_ASPRINTF
extern int asprintf(char **str, const char *fmt, ...);
#endif

#endif /* CONFIG_H */
])

AH_BOTTOM([#if defined __GNUC__ &&  __GNUC__ > 6
    #define GCC_FALLTHROUGH __attribute__((fallthrough));
#else
    #define GCC_FALLTHROUGH /* fall through */
#endif
])

if test "$enable_werror" = yes; then
  CFLAGS="$CFLAGS -Werror"
fi

AC_CONFIG_HEADERS(config.h)

AC_CONFIG_FILES([Makefile
libsasl2.pc
include/Makefile
saslauthd/Makefile
sasldb/Makefile
common/Makefile
plugins/Makefile
lib/Makefile
utils/Makefile
sample/Makefile
pwcheck/Makefile
tests/Makefile])
AC_OUTPUT

AC_MSG_NOTICE([

cyrus-sasl - $VERSION

• Prefix: $prefix
• Plugins: $SASL_MECHS

Now type 'make' to build $PACKAGE
])
