#!/bin/bash
# Test saslauthd's LDAP backend against a real slapd.
#
#   tests/saslauthd-ldap/run.sh
#
# Builds saslauthd with LDAP from this tree, starts a private slapd on
# 127.0.0.1:3890, and checks each ldap_auth_method (bind, fastbind):
#
#   - the right password works, a wrong one doesn't;
#   - after the password changes, the old one stops working (#550: a
#     cached bind kept accepting it);
#   - with slapd stopped, no password works.
#
# Needs slapd, ldap-utils and the OpenLDAP headers (Debian/Ubuntu paths).
# Uses saslauthd as already built in this tree, if it is (CI builds it in
# the minimal job); otherwise builds it, with any extra configure
# arguments in $CONFIGURE_FLAGS and CFLAGS from the environment.
# Exits nonzero if any check fails.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
url=ldap://127.0.0.1:3890/
base=dc=test
admin=cn=admin,$base
adminpw=secret

saslauthd_pid=
cleanup() {
    [ -n "$saslauthd_pid" ] && kill "$saslauthd_pid" 2>/dev/null || true
    [ -f "$work/slapd.pid" ] && kill "$(cat "$work/slapd.pid")" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

# --- Build ---------------------------------------------------------------
cd "$top"
if [ ! -x saslauthd/saslauthd ]; then
    [ -x configure ] || NOCONFIGURE=1 ./autogen.sh
    ./configure --with-ldap --with-saslauthd="$work/run" --without-icu \
        --with-dblib=none ${CONFIGURE_FLAGS:-} >"$work/configure.log" 2>&1 ||
        { tail -40 "$work/configure.log"; exit 1; }
    make -j"$(nproc)" >"$work/make.log" 2>&1 ||
        { tail -40 "$work/make.log"; exit 1; }
fi
grep -q '^#define HAVE_LDAP' config.h ||
    { echo "saslauthd was built without LDAP" >&2; exit 1; }

# --- slapd ---------------------------------------------------------------
# Run a copy of the binary: Ubuntu's AppArmor profile for /usr/sbin/slapd
# doesn't allow our files.
mkdir -p "$work/db" "$work/run"
cp /usr/sbin/slapd "$work/slapd"
cat >"$work/slapd.conf" <<EOF
include /etc/ldap/schema/core.schema
include /etc/ldap/schema/cosine.schema
include /etc/ldap/schema/inetorgperson.schema
modulepath /usr/lib/ldap
moduleload back_mdb
pidfile $work/slapd.pid
database mdb
suffix "$base"
rootdn "$admin"
rootpw $adminpw
directory $work/db
EOF

start_slapd() {
    "$work/slapd" -f "$work/slapd.conf" -h "$url" -s 0 ||
        { echo "slapd didn't start" >&2; exit 1; }
    for _ in $(seq 50); do
        ldapsearch -x -H "$url" -b "" -s base >/dev/null 2>&1 && return
        sleep 0.1
    done
    echo "slapd didn't answer" >&2
    exit 1
}

stop_slapd() {
    kill "$(cat "$work/slapd.pid")"
    for _ in $(seq 50); do
        [ -f "$work/slapd.pid" ] || return 0
        sleep 0.1
    done
}

set_password() {
    ldapmodify -x -H "$url" -D "$admin" -w "$adminpw" >/dev/null <<EOF
dn: uid=alice,ou=people,$base
changetype: modify
replace: userPassword
userPassword: $1
EOF
}

start_slapd
ldapadd -x -H "$url" -D "$admin" -w "$adminpw" >/dev/null <<EOF
dn: $base
objectClass: dcObject
objectClass: organization
o: test
dc: test

dn: ou=people,$base
objectClass: organizationalUnit
ou: people

dn: uid=alice,ou=people,$base
objectClass: inetOrgPerson
uid: alice
cn: Alice
sn: Alice
userPassword: old-password
EOF

# --- Checks --------------------------------------------------------------
failures=0

# check DESCRIPTION PASSWORD WANT: WANT is OK or NO.
check() {
    local out got
    out=$(saslauthd/testsaslauthd -f "$work/run/mux" -u alice -p "$2" 2>&1 || true)
    case "$out" in
        *'OK "Success."'*) got=OK ;;
        *) got=NO ;;
    esac
    if [ "$got" = "$3" ]; then
        echo "PASS: $method: $1"
    else
        echo "FAIL: $method: $1: want $3, got: $out"
        failures=$((failures + 1))
    fi
}

for method in bind fastbind; do
    [ -f "$work/slapd.pid" ] || start_slapd
    set_password old-password

    if [ "$method" = fastbind ]; then
        filter="uid=%u,ou=people,$base"
    else
        filter="(uid=%u)"
    fi
    cat >"$work/saslauthd.conf" <<EOF
ldap_servers: $url
ldap_search_base: ou=people,$base
ldap_bind_dn: $admin
ldap_password: $adminpw
ldap_auth_method: $method
ldap_filter: $filter
EOF

    # One worker, so every request sees the previous one's LDAP state.
    # Its own session: on SIGTERM, saslauthd kills its process group.
    setsid saslauthd/saslauthd -a ldap -O "$work/saslauthd.conf" -m "$work/run" \
        -n 1 -d >"$work/saslauthd-$method.log" 2>&1 &
    saslauthd_pid=$!
    for _ in $(seq 50); do
        [ -S "$work/run/mux" ] && break
        sleep 0.1
    done

    check "right password" old-password OK
    check "wrong password" wrong-password NO
    check "right password again" old-password OK
    set_password new-password
    check "old password after a change" old-password NO
    check "new password after a change" new-password OK
    stop_slapd
    check "new password with slapd down" new-password NO

    kill "$saslauthd_pid"
    wait "$saslauthd_pid" 2>/dev/null || true
    saslauthd_pid=
    rm -f "$work/run/mux"
done

if [ "$failures" -ne 0 ]; then
    echo "$failures check(s) failed; saslauthd logs:"
    tail -n 30 "$work"/saslauthd-*.log
    exit 1
fi
echo "All checks passed."
