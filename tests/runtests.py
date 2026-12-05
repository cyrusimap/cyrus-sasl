#!/usr/bin/env python3

import argparse
import base64
import os
import shutil
import signal
import subprocess
import sys
import time
from string import Template


# Tests that fail because of known, unfixed bugs.  They're reported as
# XFAIL and don't fail the run; if one passes, the run fails (XPASS) so the
# entry gets removed and the test guards against regressions.
KNOWN_FAILURES = {
}


def run_test(name, test, *args):
    """ Run one test, applying KNOWN_FAILURES; return 1 if it counts as failed """
    print('{}:'.format(name))
    print('    ', end='')
    err = test(*args)
    known = KNOWN_FAILURES.get(name)
    if not known:
        return err
    if err:
        print('    XFAIL: known bug: {}'.format(known))
        return 0
    print('    XPASS: known bug appears fixed, remove "{}" from '
          'KNOWN_FAILURES: {}'.format(name, known))
    return 1


KRB5_TOOLS = ('krb5kdc', 'kdb5_util', 'kadmin.local')
KRB5_TOOLS_PATH = '/sbin:/bin:/usr/sbin:/usr/bin'


def missing_gssapi_prereqs():
    """ Return why the GSSAPI tests can't run, or None if they can """
    missing = []
    for pkg in ('socket_wrapper', 'nss_wrapper'):
        try:
            found = subprocess.call(['pkg-config', '--exists', pkg]) == 0
        except FileNotFoundError:
            return 'pkg-config not found'
        if not found:
            missing.append(pkg)
    path = os.pathsep.join([os.environ.get('PATH', ''), KRB5_TOOLS_PATH])
    missing += [tool for tool in KRB5_TOOLS if not shutil.which(tool, path=path)]
    if missing:
        return 'missing ' + ', '.join(missing)
    return None


def saslpasswd2_path(testdir):
    return os.path.join(testdir, '../../utils/saslpasswd2')


def missing_plain_prereqs(testdir):
    """ Return why the SASLDB PLAIN tests can't run, or None if they can """
    if not os.access(saslpasswd2_path(testdir), os.X_OK):
        return 'utils/saslpasswd2 not built (configure without a sasldb backend)'
    return None


def saslauthd_path(testdir, prog):
    return os.path.join(testdir, '../../saslauthd', prog)


def missing_saslauthd_prereqs(testdir):
    """ Return why the saslauthd tests can't run, or None if they can """
    if not os.access(saslauthd_path(testdir, 'saslauthd'), os.X_OK):
        return 'saslauthd not built (configure --without-saslauthd)'
    return None


def missing_saslauthd_sasldb_prereqs(testdir):
    """ Return why the saslauthd sasldb tests can't run, or None if they can """
    reason = missing_plain_prereqs(testdir)
    if reason:
        return reason
    saslauthd = saslauthd_path(testdir, 'saslauthd')
    if not os.access(saslauthd, os.X_OK):
        return 'saslauthd not built (configure --without-saslauthd)'
    out = subprocess.run([saslauthd, '-v'], stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, timeout=5).stdout
    if b'sasldb' not in out.split(b'authentication mechanisms:')[-1].split():
        return 'saslauthd built without sasldb (configure --enable-auth-sasldb)'
    return None


def sanitizer_env():
    """ Sanitizer settings for test programs (see --enable-sanitizers)

    Test programs get their own environment, so pass these through.  Leak
    reports are off by default: the library and tools have known leaks at
    exit that would fail every test.  Set ASAN_OPTIONS to override.
    """
    return {'ASAN_OPTIONS': os.environ.get('ASAN_OPTIONS', 'detect_leaks=0'),
            'UBSAN_OPTIONS': os.environ.get('UBSAN_OPTIONS', 'print_stacktrace=1')}


def setup_socket_wrappers(testdir):
    """ Try to set up socket wrappers """
    wrapdir = os.path.join(testdir, 'w')
    os.makedirs(wrapdir)

    wrappers = subprocess.Popen(['pkg-config', '--exists', 'socket_wrapper'])
    wrappers.wait()
    if wrappers.returncode != 0:
        raise Exception('Socket Wrappers not available')

    wrappers = subprocess.Popen(['pkg-config', '--exists', 'nss_wrapper'])
    wrappers.wait()
    if wrappers.returncode != 0:
        raise Exception('NSS Wrappers not available')

    hosts = os.path.join(wrapdir, 'hosts')
    with open(hosts, 'w+') as conffile:
        conffile.write('127.0.0.9 host.realm.test')

    return {'LD_PRELOAD': 'libsocket_wrapper.so libnss_wrapper.so',
            'SOCKET_WRAPPER_DIR': wrapdir,
            'SOCKET_WRAPPER_DEFAULT_IFACE': '9',
            'NSS_WRAPPER_HOSTNAME': 'host.realm.test',
            'NSS_WRAPPER_HOSTS': hosts}


KERBEROS_CONF = '''
[libdefaults]
  default_realm = REALM.TEST
  dns_lookup_realm = false
  dns_lookup_kdc = false
  rdns = false
  ticket_lifetime = 24h
  forwardable = yes
  default_ccache_name = FILE://${TESTDIR}/ccache
  udp_preference_limit = 1

[domain_realm]
  .realm.test = REALM.TEST
  realm.test = REALM.TEST

[realms]
 REALM.TEST = {
  kdc = 127.0.0.9
  admin_server = 127.0.0.9
  acl_file = ${TESTDIR}/kadm.acl
  dict_file = /usr/share/dict/words
  admin_keytab = ${TESTDIR}/kadm.keytab
  database_name = ${TESTDIR}/kdc.db
  key_stash_file = ${TESTDIR}/kdc.stash
 }

[kdcdefaults]
 kdc_ports = 88
 kdc_tcp_ports = 88

[logging]
  kdc = FILE:${TESTDIR}/kdc.log
  admin_server = FILE:${TESTDIR}/kadm.log
  default = FILE:${TESTDIR}/krb5.log
'''


def setup_kdc(testdir, env):
    """ Setup KDC and start process """
    krbconf = os.path.join(testdir, 'krb.conf')
    env['KRB5_CONFIG'] = krbconf

    kenv = {'KRB5_KDC_PROFILE': krbconf,
            'PATH': '/sbin:/bin:/usr/sbin:/usr/bin'}
    kenv.update(env)

    # KDC/KRB5 CONFIG
    templ = Template(KERBEROS_CONF)
    text = templ.substitute({'TESTDIR': testdir})
    with open(krbconf, 'w+') as conffile:
        conffile.write(text)

    testlog = os.path.join(testdir, 'kdc.log')
    log = open(testlog, 'a')

    subprocess.check_call([
        "kdb5_util", "create",
        "-r", "REALM.TEST", "-s", "-P", "password"
        ], stdout=log, stderr=log, env=kenv, timeout=5)

    kdc = subprocess.Popen(['krb5kdc', '-n'], env=kenv, preexec_fn=os.setsid)
    time.sleep(5)

    # Add a user and genrate a keytab
    keytab = os.path.join(testdir, "user.keytab")
    subprocess.check_call([
        "kadmin.local", "-q",
        "addprinc -randkey user"
        ], stdout=log, stderr=log, env=kenv, timeout=5)

    subprocess.check_call([
        "kadmin.local", "-q",
        "ktadd -k {} user".format(keytab)
        ], stdout=log, stderr=log, env=kenv, timeout=5)
    env['KRB5_CLIENT_KTNAME'] = keytab

    # A client keytab whose first entry is unusable: its key is stale.
    # Without gssapi_client_principal, the client picks that entry.
    keytab = os.path.join(testdir, "multi.keytab")
    for query in ("addprinc -randkey stale",
                  "ktadd -k {} stale".format(keytab),
                  "cpw -randkey stale",
                  "ktadd -k {} -norandkey user".format(keytab)):
        subprocess.check_call(["kadmin.local", "-q", query],
                              stdout=log, stderr=log, env=kenv, timeout=5)

    # Add a service and genrate a keytab
    keytab = os.path.join(testdir, "test.keytab")
    subprocess.check_call([
        "kadmin.local", "-q",
        "addprinc -randkey test/host.realm.test"
        ], stdout=log, stderr=log, env=kenv, timeout=5)
    subprocess.check_call([
        "kadmin.local", "-q",
        "addprinc -randkey test/random.realm.test"
        ], stdout=log, stderr=log, env=kenv, timeout=5)

    subprocess.check_call([
        "kadmin.local", "-q",
        "ktadd -k {} test/host.realm.test".format(keytab)
        ], stdout=log, stderr=log, env=kenv, timeout=5)
    subprocess.check_call([
        "kadmin.local", "-q",
        "ktadd -k {} test/random.realm.test".format(keytab)
        ], stdout=log, stderr=log, env=kenv, timeout=5)
    env['KRB5_KTNAME'] = keytab

    return kdc, env

def gssapi_basic_test(kenv):
    try:
        srv = subprocess.Popen(["../tests/t_gssapi_srv"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def gssapi_channel_binding_test(kenv):
    try:
        bindings = base64.b64encode("MATCHING CBS".encode('utf-8'))
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-c", bindings],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-c", bindings],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def gssapi_accept_any_test(kenv):
    try:
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-p", "*"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-h", "random.realm.test"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def gssapi_service_principal_test(kenv):
    try:
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-p", "test@random.realm.test"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-h", "random.realm.test"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=10)
            srv.wait(timeout=10)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def gssapi_keytab_test(kenv):
    try:
        newkenv = dict(kenv)
        del newkenv['KRB5_KTNAME']
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-k", kenv['KRB5_KTNAME']],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=newkenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def gssapi_channel_binding_mismatch_test(kenv):
    result = "FAIL"
    try:
        bindings = base64.b64encode("SRV CBS".encode('utf-8'))
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-c", bindings],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        bindings = base64.b64encode("CLI CBS".encode('utf-8'))
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-c", bindings],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            cli_err = cli.stderr.read().decode('utf-8').strip()
            srv_err = srv.stderr.read().decode('utf-8').strip()
            if "authentication failure" in srv_err:
                result = "PASS"
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli_err, srv.returncode, srv_err))
    except Exception as e:
        print("{}: {}".format(result, e))
        return 0 if result == "PASS" else 1

    print("FAIL: This test should fail [CLI({}) SRV({})]".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 1

def gssapi_exchange(srv_args, cli_args, env):
    """ Run t_gssapi_srv and t_gssapi_cli; raise if either fails """
    srv = subprocess.Popen(["../tests/t_gssapi_srv"] + srv_args,
                           stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=env)
    srv.stdout.readline() # Wait for srv to say it is ready
    cli = subprocess.Popen(["../tests/t_gssapi_cli"] + cli_args,
                           stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, env=env)
    try:
        cli.wait(timeout=10)
        if cli.returncode != 0:
            # the server would wait for a client that never connects
            srv.kill()
        srv.wait(timeout=10)
    except Exception as e:
        print("Failed on {}".format(e));
        cli.kill()
        srv.kill()
    if cli.returncode != 0 or srv.returncode != 0:
        raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
            cli.returncode, cli.stderr.read().decode('utf-8'),
            srv.returncode, srv.stderr.read().decode('utf-8')))
    return "CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip())

def gssapi_expect(srv_args, cli_args, env, succeed):
    """ Return 0 if the exchange succeeds or fails as expected """
    try:
        out = gssapi_exchange(srv_args, cli_args, env)
    except Exception as e:
        print("{}: {}".format("FAIL" if succeed else "PASS", e))
        return 1 if succeed else 0
    if succeed:
        print("PASS: {}".format(out))
        return 0
    print("FAIL: This test should fail [{}]".format(out))
    return 1

def multi_keytab_env(kenv):
    """ The stale-first client keytab, with an empty credential cache """
    env = dict(kenv)
    env['KRB5_CLIENT_KTNAME'] = os.path.join(
        os.path.dirname(kenv['KRB5_CLIENT_KTNAME']), "multi.keytab")
    env['KRB5CCNAME'] = "MEMORY:"
    return env

def gssapi_default_client_principal_test(kenv):
    return gssapi_expect([], [], multi_keytab_env(kenv), False)

def gssapi_client_principal_test(kenv):
    return gssapi_expect([], ["-C", "user@REALM.TEST"],
                         multi_keytab_env(kenv), True)

def gssapi_default_target_test(kenv):
    return gssapi_expect(["-p", "test@random.realm.test"],
                         ["-h", "nowhere.realm.test"], kenv, False)

def gssapi_target_principal_test(kenv):
    return gssapi_expect(["-p", "test@random.realm.test"],
                         ["-h", "nowhere.realm.test",
                          "-T", "test/random.realm.test@REALM.TEST"],
                         kenv, True)

def gss_spnego_basic_test(kenv):
    try:
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-N"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-N"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def gss_spnego_zeromaxssf_test(kenv):
    try:
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-N", "-z"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-N", "-z"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=kenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def gssapi_tests(testdir):
    """ SASL/GSSAPI Tests """
    env = setup_socket_wrappers(testdir)
    env.update(sanitizer_env())
    kdc, kenv = setup_kdc(testdir, env)
    #print("KDC: {}, ENV: {}".format(kdc, kenv))
    kenv['KRB5_TRACE'] = os.path.join(testdir, 'trace.log')

    err = 0
    err += run_test('GSSAPI BASIC', gssapi_basic_test, kenv)
    err += run_test('GSSAPI ACCEPT ANY', gssapi_accept_any_test, kenv)
    err += run_test('GSSAPI SERVICE PRINCIPAL', gssapi_service_principal_test, kenv)
    err += run_test('GSSAPI KEYTAB', gssapi_keytab_test, kenv)
    err += run_test('GSSAPI CHANNEL BINDING', gssapi_channel_binding_test, kenv)
    err += run_test('GSSAPI CHANNEL BINDING MISMTACH',
                    gssapi_channel_binding_mismatch_test, kenv)
    err += run_test('GSSAPI DEFAULT CLIENT PRINCIPAL',
                    gssapi_default_client_principal_test, kenv)
    err += run_test('GSSAPI CLIENT PRINCIPAL', gssapi_client_principal_test, kenv)
    err += run_test('GSSAPI DEFAULT TARGET', gssapi_default_target_test, kenv)
    err += run_test('GSSAPI TARGET PRINCIPAL', gssapi_target_principal_test, kenv)
    err += run_test('GSS-SPNEGO BASIC', gss_spnego_basic_test, kenv)
    err += run_test('GSS-SPNEGO 0 MAXSSF', gss_spnego_zeromaxssf_test, kenv)

    os.killpg(kdc.pid, signal.SIGTERM)
    return err

def setup_plain(testdir):
    """ Create sasldb file """
    sasldbfile = os.path.join(testdir, 'testsasldb.db')

    # libsasl reads the plugin directory from SASL_PLUGINDIR (see
    # SASL_PLUGIN_PATH_ATTR in configure.ac).
    # No socket_wrapper here, so use a real loopback address: only Linux
    # answers on 127.0.0.9.
    sasldbenv = {'SASL_PLUGINDIR': os.path.join(testdir, '../../plugins/.libs'),
                 'LD_LIBRARY_PATH' : os.path.join(testdir, '../../lib/.libs'),
                 'T_ADDR': '127.0.0.1'}
    sasldbenv.update(sanitizer_env())

    passwdprog = saslpasswd2_path(testdir)

    echo = subprocess.Popen(('echo', '1234567'), stdout=subprocess.PIPE)
    # Options before the user name: BSD getopt() stops at the first
    # non-option argument.
    subprocess.check_call([
        passwdprog, "-f", sasldbfile, "-c", "-u", "host.realm.test", "-p",
        "test"
        ], stdin=echo.stdout, env=sasldbenv, timeout=5)

    return (sasldbfile, sasldbenv)

def plain_test(sasldbfile, sasldbenv):
    try:
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-P", sasldbfile],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=sasldbenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-P", "1234567"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=sasldbenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli.stderr.read().decode('utf-8'),
                srv.returncode, srv.stderr.read().decode('utf-8')))
    except Exception as e:
        print("FAIL: {}".format(e))
        return 1

    print("PASS: PLAIN CLI({}) SRV({})".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 0

def plain_mismatch_test(sasldbfile, sasldbenv):
    result = "FAIL"
    try:
        srv = subprocess.Popen(["../tests/t_gssapi_srv", "-P", sasldbfile],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=sasldbenv)
        srv.stdout.readline() # Wait for srv to say it is ready
        bindings = base64.b64encode("CLI CBS".encode('utf-8'))
        cli = subprocess.Popen(["../tests/t_gssapi_cli", "-P", "12345678"],
                               stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, env=sasldbenv)
        try:
            cli.wait(timeout=5)
            srv.wait(timeout=5)
        except Exception as e:
            print("Failed on {}".format(e));
            cli.kill()
            srv.kill()
        if cli.returncode != 0 or srv.returncode != 0:
            cli_err = cli.stderr.read().decode('utf-8').strip()
            srv_err = srv.stderr.read().decode('utf-8').strip()
            if "authentication failure" in srv_err:
                result = "PASS"
            raise Exception("CLI ({}): {} --> SRV ({}): {}".format(
                cli.returncode, cli_err, srv.returncode, srv_err))
    except Exception as e:
        print("{}: {}".format(result, e))
        return 0 if result == "PASS" else 1

    print("FAIL: This test should fail [CLI({}) SRV({})]".format(
        cli.stdout.read().decode('utf-8').strip(),
        srv.stdout.read().decode('utf-8').strip()))
    return 1

def plain_tests(testdir):
    sasldbfile, sasldbenv = setup_plain(testdir)
    #print("DB file: {}, ENV: {}".format(sasldbfile, sasldbenv))
    err = 0
    err += run_test('SASLDB PLAIN', plain_test, sasldbfile, sasldbenv)
    err += run_test('SASLDB PLAIN PASSWORD MISMATCH', plain_mismatch_test,
                    sasldbfile, sasldbenv)

    return err

def saslauthd_uses_doors(testdir):
    """ Whether saslauthd was built with the doors IPC (Solaris) """
    with open(os.path.join(testdir, '../../config.h')) as f:
        return any(line.startswith('#define USE_DOORS') for line in f)


def saslauthd_foreground_exit_test(testdir):
    """ saslauthd -d must stop its workers, and only them, on exit """
    rundir = os.path.join(testdir, 'saslauthd-fg')
    os.makedirs(rundir)
    log = os.path.join(rundir, 'log')
    # With doors, the door library runs threads, not prefork workers.
    doors = saslauthd_uses_doors(testdir)
    nworkers = 0 if doors else 2
    if doors:
        # Wait for the door to be attached.
        ready = "grep -q 'door on:' \"$3\""
    else:
        # Wait for both workers: saslauthd listens on mux before it forks.
        ready = "[ \"$(grep -c 'forked child:' \"$3\")\" -ge 2 ]"
    # The shell stands in for whatever started saslauthd: it shares
    # saslauthd's process group, and must survive saslauthd's exit.
    script = """
        "$1" -a getpwent -m "$2" -d -n 3 2>"$3" &
        pid=$!
        i=0
        until READY || [ $i -ge 100 ]; do
            sleep 0.1
            i=$((i + 1))
        done
        kill -TERM $pid
        wait $pid
        echo "SURVIVED $?"
    """.replace('READY', ready)
    sh = subprocess.run(['sh', '-c', script, 'sh',
                         saslauthd_path(testdir, 'saslauthd'), rundir, log],
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                        start_new_session=True, timeout=30)
    out = sh.stdout.decode('utf-8').strip()
    if 'SURVIVED' not in out:
        print("FAIL: saslauthd's exit killed its caller ({})".format(
            sh.returncode))
        return 1

    with open(log) as f:
        workers = [int(line.split()[-1]) for line in f
                   if 'forked child:' in line]
    if len(workers) != nworkers:
        print("FAIL: expected {} forked workers, log shows {}".format(
            nworkers, workers))
        return 1
    for _ in range(50):
        alive = []
        for pid in workers:
            try:
                os.kill(pid, 0)
                alive.append(pid)
            except ProcessLookupError:
                pass
        if not alive:
            break
        time.sleep(0.1)
    if alive:
        print("FAIL: workers still running: {}".format(alive))
        for pid in alive:
            os.kill(pid, signal.SIGKILL)
        return 1

    print("PASS: {}, workers {} stopped".format(out, workers))
    return 0

def saslauthd_tests(testdir):
    return run_test('SASLAUTHD FOREGROUND EXIT',
                    saslauthd_foreground_exit_test, testdir)


def saslauthd_sasldb_tests(testdir):
    """ saslauthd -a sasldb, against the SASLDB PLAIN database """
    sasldbfile, env = setup_plain(testdir)
    env = dict(env)
    env['SASL_DBNAME'] = sasldbfile
    rundir = os.path.join(testdir, 'saslauthd')
    os.makedirs(rundir)
    mux = os.path.join(rundir, 'mux')

    srv = subprocess.Popen([saslauthd_path(testdir, 'saslauthd'),
                            '-a', 'sasldb', '-m', rundir, '-d', '-n', '0'],
                           stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, env=env,
                           start_new_session=True)
    for _ in range(50):
        if os.path.exists(mux) or srv.poll() is not None:
            break
        time.sleep(0.1)

    def check(password, expect):
        if srv.poll() is not None:
            print("FAIL: saslauthd exited ({}): {}".format(
                srv.returncode, srv.stderr.read().decode('utf-8')))
            return 1
        cli = subprocess.run([saslauthd_path(testdir, 'testsaslauthd'),
                              '-u', 'test', '-r', 'host.realm.test',
                              '-p', password, '-f', mux],
                             stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, env=env, timeout=10)
        out = cli.stdout.decode('utf-8').strip()
        if expect not in out:
            print("FAIL: expected {}, got: {}".format(expect, out))
            return 1
        print("PASS: {}".format(out))
        return 0

    err = 0
    try:
        err += run_test('SASLAUTHD SASLDB', check, '1234567', 'OK')
        err += run_test('SASLAUTHD SASLDB PASSWORD MISMATCH', check,
                        'wrong', 'NO')
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=5)
        except subprocess.TimeoutExpired:
            srv.kill()
    return err

if __name__ == "__main__":

    P = argparse.ArgumentParser(description='Cyrus SASL Tests')
    P.add_argument('--testdir', default=os.path.join(os.getcwd(), '.tests'),
                   help="Directory for running tests")
    P.add_argument('--no-skip', action='store_true',
                   help="Fail instead of skipping tests whose prerequisites "
                        "are missing")
    A = vars(P.parse_args())

    T = A['testdir']

    if os.path.exists(T):
        shutil.rmtree(T)
    os.makedirs(T)

    err = 0
    skipped = 0
    groups = (('SASLDB PLAIN', missing_plain_prereqs(T), plain_tests),
              ('SASLAUTHD', missing_saslauthd_prereqs(T), saslauthd_tests),
              ('SASLAUTHD SASLDB', missing_saslauthd_sasldb_prereqs(T),
               saslauthd_sasldb_tests),
              ('GSSAPI', missing_gssapi_prereqs(), gssapi_tests))
    for name, missing, run in groups:
        if missing:
            print('SKIP: {} tests: {}'.format(name, missing))
            skipped += 1
            continue
        err += run(T)

    if err != 0:
        print('{} test(s) FAILED'.format(err))
        sys.exit(-1)
    if skipped and A['no_skip']:
        print('{} test group(s) SKIPPED and --no-skip given'.format(skipped))
        sys.exit(-1)
