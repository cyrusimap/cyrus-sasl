#!/bin/sh
# Test saslauthd's doors IPC (Solaris) end to end.
#
#   tests/saslauthd-doors/run.sh
#
# Starts saslauthd -a shadow over a door from this tree, adds a throwaway
# user with a known password, and checks with testsaslauthd that:
#
#   - the right password works and a wrong one doesn't;
#   - many concurrent requests against a small thread pool (-n 2) all get
#     an answer, so need_thread() keeps the pool alive.
#
# Needs root (to add the user and read /etc/shadow) and a tree already
# configured --with-ipctype=doors and built.  Exits nonzero if any check
# fails.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
user=sasldoors
pass='Do0rs-test'
work=$(mktemp -d)
run=$work/run

saslauthd_pid=
cleanup() {
    [ -n "$saslauthd_pid" ] && kill "$saslauthd_pid" 2>/dev/null || true
    userdel "$user" 2>/dev/null || true
    if [ -s "$work/saslauthd.log" ]; then
        echo "== saslauthd log"
        cat "$work/saslauthd.log"
    fi
    rm -rf "$work"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

[ "$(id -u)" = 0 ] || fail "must run as root"
cd "$top"
grep -q '^#define USE_DOORS' config.h ||
    fail "not configured --with-ipctype=doors"
[ -x saslauthd/saslauthd ] && [ -x saslauthd/testsaslauthd ] ||
    fail "saslauthd isn't built"

# --- User --------------------------------------------------------------
userdel "$user" 2>/dev/null || true
useradd "$user"
hash=$(perl -e 'print crypt($ARGV[0], q($5$doorstst$))' "$pass")
case $hash in
    '$5$'*) ;;
    *) fail "crypt() can't make a SHA-256 hash: $hash" ;;
esac
HASH=$hash perl -pi -e \
    's/^('"$user"'):[^:]*:/$1:$ENV{HASH}:/' /etc/shadow
grep -q "^$user:\\\$5\\\$" /etc/shadow || fail "couldn't set the password"

# --- saslauthd ---------------------------------------------------------
mkdir -p "$run"
# In its own process group: on exit, saslauthd in the foreground signals
# its whole group (fixed in #1007), which would take this script with it.
perl -e 'setpgrp(0, 0); exec @ARGV or die "exec: $!\n"' \
    saslauthd/saslauthd -a shadow -m "$run" -n 2 -d >"$work/saslauthd.log" 2>&1 &
saslauthd_pid=$!

i=0
until [ -n "$(find "$run/mux" -type D 2>/dev/null)" ]; do
    i=$((i + 1))
    [ $i -le 15 ] || fail "saslauthd didn't attach its door"
    kill -0 "$saslauthd_pid" 2>/dev/null || fail "saslauthd exited"
    sleep 1
done

check() {
    out=$(saslauthd/testsaslauthd -f "$run/mux" -u "$user" -p "$2" 2>&1) || true
    case $out in
        *"$1"*) echo "ok: $3" ;;
        *) fail "$3: got: $out" ;;
    esac
}

check 'OK' "$pass" "right password"
check 'NO' "wrong-$pass" "wrong password"

# --- Concurrency -------------------------------------------------------
pids=
n=0
while [ $n -lt 20 ]; do
    saslauthd/testsaslauthd -f "$run/mux" -u "$user" -p "$pass" \
        >"$work/par.$n" 2>&1 &
    pids="$pids $!"
    n=$((n + 1))
done
for p in $pids; do wait "$p" || true; done

n=0
while [ $n -lt 20 ]; do
    grep -q 'OK' "$work/par.$n" ||
        fail "concurrent request $n: got: $(cat "$work/par.$n")"
    n=$((n + 1))
done
echo "ok: 20 concurrent requests"

kill -0 "$saslauthd_pid" 2>/dev/null || fail "saslauthd died"
echo "PASS"
