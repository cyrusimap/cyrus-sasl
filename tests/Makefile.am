# Makefile.am -- automake input for cyrus-sasl tests
# Simo Sorce
#
################################################################
# Copyright (c) 2000 Carnegie Mellon University.  All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions
# are met:
#
# 1. Redistributions of source code must retain the above copyright
#    notice, this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in
#    the documentation and/or other materials provided with the
#    distribution.
#
# 3. The name "Carnegie Mellon University" must not be used to
#    endorse or promote products derived from this software without
#    prior written permission. For permission or any other legal
#    details, please contact
#      Office of Technology Transfer
#      Carnegie Mellon University
#      5000 Forbes Avenue
#      Pittsburgh, PA  15213-3890
#      (412) 268-4387, fax: (412) 268-7395
#      tech-transfer@andrew.cmu.edu
#
# 4. Redistributions of any form whatsoever must retain the following
#    acknowledgment:
#    "This product includes software developed by Computing Services
#     at Carnegie Mellon University (http://www.cmu.edu/computing/)."
#
# CARNEGIE MELLON UNIVERSITY DISCLAIMS ALL WARRANTIES WITH REGARD TO
# THIS SOFTWARE, INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS, IN NO EVENT SHALL CARNEGIE MELLON UNIVERSITY BE LIABLE
# FOR ANY SPECIAL, INDIRECT OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
# AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING
# OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
#
################################################################

AM_CPPFLAGS=-I$(top_srcdir)/include -I$(top_srcdir)/common -DPLUGINDIR='"$(abs_top_builddir)/plugins/.libs"'

COMMON_LDADD = ../lib/libsasl2.la $(GSSAPIBASE_LIBS) $(GSSAPI_LIBS) $(LIB_SOCKET)

if BUILD_LIBOBJ
TEST_COMPAT_OBJS = ../lib/libobj.la
else
TEST_COMPAT_OBJS =
endif

t_gssapi_cli_SOURCES = \
	t_common.c \
	t_common.h \
	t_gssapi_cli.c

t_gssapi_cli_LDADD = $(COMMON_LDADD)

t_gssapi_srv_SOURCES = \
	t_common.c \
	t_common.h \
	t_gssapi_srv.c

t_gssapi_srv_LDADD = $(COMMON_LDADD)

t_srv_SOURCES = \
	t_wire.c \
	t_wire.h \
	t_srv.c

t_srv_LDADD = $(COMMON_LDADD) $(TEST_COMPAT_OBJS)

t_cli_SOURCES = \
	t_wire.c \
	t_wire.h \
	t_cli.c

t_cli_LDADD = $(COMMON_LDADD) $(TEST_COMPAT_OBJS)

t_initrace_SOURCES = t_initrace.c
t_initrace_LDADD = $(COMMON_LDADD)

t_oldplug_SOURCES = t_oldplug.c
t_oldplug_LDADD = $(COMMON_LDADD)

t_connerr_SOURCES = t_connerr.c
t_connerr_LDADD = $(COMMON_LDADD)

t_dupmech_SOURCES = t_dupmech.c
t_dupmech_LDADD = $(COMMON_LDADD)

t_oauthbearer_SOURCES = t_oauthbearer.c
t_oauthbearer_CPPFLAGS = $(AM_CPPFLAGS) \
	-DT_BUILD_PLUGINDIR='"$(abs_top_builddir)/plugins/.libs"' \
	-DT_BUILD_TESTPLUGINDIR='"$(abs_builddir)/.libs"'
t_oauthbearer_LDADD = $(COMMON_LDADD)

# A bearer token validator that t_oauthbearer loads from .libs.  -rpath
# makes it a loadable module rather than a convenience library.
check_LTLIBRARIES = libtvalidator.la
libtvalidator_la_SOURCES = t_validator_mod.c
libtvalidator_la_LDFLAGS = -module -avoid-version -no-undefined \
	-rpath $(abs_builddir)

check_PROGRAMS = t_crypto \
	t_gssapi_cli \
	t_gssapi_srv \
	t_srv \
	t_cli \
	t_initrace \
	t_oldplug \
	t_connerr \
	t_dupmech \
	t_format \
	t_setpass \
	t_checkpass \
	t_syslog \
	t_plugdir \
	t_mechlist \
	t_oauthbearer \
	t_utf8verify \
	$(NULL)

t_format_SOURCES = t_format.c
t_format_LDADD = $(COMMON_LDADD)

t_setpass_SOURCES = t_setpass.c
t_setpass_LDADD = $(COMMON_LDADD)

t_checkpass_SOURCES = t_checkpass.c
t_checkpass_LDADD = $(COMMON_LDADD)

t_syslog_SOURCES = t_syslog.c
t_syslog_LDADD = $(COMMON_LDADD)

t_plugdir_SOURCES = t_plugdir.c
t_plugdir_LDADD = $(COMMON_LDADD)

t_mechlist_SOURCES = t_mechlist.c
t_mechlist_LDADD = $(COMMON_LDADD)

t_utf8verify_SOURCES = t_utf8verify.c
t_utf8verify_LDADD = $(COMMON_LDADD)

t_crypto_SOURCES = t_crypto.c
t_crypto_LDADD = ../common/libsasl_crypto.la $(CRYPTO_LIBS) $(LIB_SOCKET)

TESTS = t_crypto t_oldplug t_connerr t_dupmech t_format t_setpass t_checkpass t_syslog t_mechlist t_oauthbearer t_utf8verify
if HAVE_CNG
check_PROGRAMS += t_cng
TESTS += t_cng
t_cng_SOURCES = t_cng.c
t_cng_LDADD = ../common/libsasl_crypto.la $(CRYPTO_LIBS)
endif
if SCRAM
check_PROGRAMS += t_scram
TESTS += t_scram t_scram_global.sh
t_scram_SOURCES = t_scram.c ../plugins/scram.c
t_scram_LDADD = ../lib/libsasl2.la ../common/libsaslprep.la ../common/libplugin_common.la ../common/libsasl_crypto.la $(SCRAM_LIBS) $(LIB_SOCKET)
endif

if SASLAUTHD
TESTS += t_saslauthd_opts.sh
endif

noinst_PROGRAMS = $(check_PROGRAMS)

EXTRA_DIST = t_scram_global.sh \
	t_saslauthd_opts.sh \
	runtests.py \
	conformance/README.md \
	conformance/krb5env.py \
	conformance/run.py \
	conformance/sasltest.py \
	conformance/test_anonymous.py \
	conformance/test_external.py \
	conformance/test_gs2.py \
	conformance/test_gssapi.py \
	conformance/test_interop.py \
	conformance/test_plain.py \
	conformance/test_random.py \
	conformance/test_scram.py \
	conformance/test_tls_cbind.py \
	conformance/tlsenv.py \
	$(NULL)

all: $(check_PROGRAMS)

# Wire-level conformance suite (Python standard library only).
# Override the interpreter with: make check PYTHON3=/path/to/python3
PYTHON3 = python3

# With --enable-sanitizers, tell the suite so it treats sanitizer reports
# as failures.
if SANITIZERS
CONFORMANCE_ENV = T_SANITIZER=1
else
CONFORMANCE_ENV =
endif

check-conformance: $(check_PROGRAMS)
	T_BUILDDIR=$(abs_builddir) T_PLUGINDIR=$(abs_top_builddir)/plugins/.libs \
	    $(CONFORMANCE_ENV) $(PYTHON3) $(srcdir)/conformance/run.py

.PHONY: check-conformance

check-local: check-conformance
if MACOSX
# skip Mac OSX for now
else
	T_PLUGINDIR=$(abs_top_builddir)/plugins/.libs ./t_initrace || test $$? -eq 77
	T_PLUGINDIR=$(abs_top_builddir)/plugins/.libs ./t_plugdir || test $$? -eq 77
	$(PYTHON3) $(srcdir)/runtests.py $(CHECKARGS)
endif

# runtests.py works in .tests
clean-local:
	-rm -rf .tests
