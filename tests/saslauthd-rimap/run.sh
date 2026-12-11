#!/bin/bash
# Test that saslauthd's rimap backend starts while DNS is down (#493).
#
#   tests/saslauthd-rimap/run.sh      (CI only: see below)
#
# Builds saslauthd from this tree, points the resolver at a nameserver
# that isn't there, and starts saslauthd with -a rimap -O imap.test/1430:
#
#   - saslauthd starts, though imap.test can't be looked up;
#   - while it still can't be, a login fails cleanly;
#   - once imap.test resolves (through /etc/hosts) to a small IMAP server
#     on 127.0.0.1:1430, the right password works and a wrong one doesn't.
#
# This edits /etc/resolv.conf and /etc/hosts with sudo, putting them back
# on exit, so it must run on a throwaway machine such as a CI runner, as a
# user with passwordless sudo.  Everything else runs as that user, so no
# root process outlives the test.
# Exits nonzero if any check fails.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
host=imap.test
port=1430

sudo -n true || { echo "this needs passwordless sudo (it edits /etc/resolv.conf)" >&2; exit 1; }

saslauthd_pid=
imapd_pid=
cleanup() {
    [ -n "$saslauthd_pid" ] && kill "$saslauthd_pid" 2>/dev/null || true
    [ -n "$imapd_pid" ] && kill "$imapd_pid" 2>/dev/null || true
    [ -n "$saslauthd_pid" ] && wait "$saslauthd_pid" 2>/dev/null || true
    [ -n "$imapd_pid" ] && wait "$imapd_pid" 2>/dev/null || true
    if [ -e "$work/resolv.conf" ] || [ -L "$work/resolv.conf" ]; then
        sudo rm -f /etc/resolv.conf
        sudo cp -P "$work/resolv.conf" /etc/resolv.conf
    fi
    [ -e "$work/hosts" ] && sudo cp "$work/hosts" /etc/hosts
    rm -rf "$work"
}
trap cleanup EXIT

# --- Build ---------------------------------------------------------------
cd "$top"
if [ ! -x saslauthd/saslauthd ]; then
    [ -x configure ] || NOCONFIGURE=1 ./autogen.sh
    ./configure --with-saslauthd="$work/run" --without-icu \
        --with-dblib=none >"$work/configure.log" 2>&1 ||
        { tail -40 "$work/configure.log"; exit 1; }
    make -j"$(nproc)" >"$work/make.log" 2>&1 ||
        { tail -40 "$work/make.log"; exit 1; }
fi

# --- Break DNS -----------------------------------------------------------
cp -P /etc/resolv.conf "$work/resolv.conf"
cp /etc/hosts "$work/hosts"
sudo rm -f /etc/resolv.conf
printf 'nameserver 127.0.0.9\noptions timeout:1 attempts:1\n' |
    sudo tee /etc/resolv.conf >/dev/null

# The resolver must report a temporary failure, as it does when the
# network or DNS isn't up yet.
python3 - "$host" <<'EOF'
import socket, sys
try:
    socket.getaddrinfo(sys.argv[1], 1430)
except socket.gaierror as e:
    if e.errno == socket.EAI_AGAIN:
        sys.exit(0)
    sys.exit("lookup failed, but not with EAI_AGAIN: %s" % e)
sys.exit("%s resolved; can't simulate DNS being down" % sys.argv[1])
EOF

# --- IMAP server ---------------------------------------------------------
cat >"$work/imapd.py" <<'EOF'
# Accepts LOGIN "alice" "secret"; everything else gets NO.
import re, socketserver, sys

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"* OK test server ready\r\n")
        for line in self.rfile:
            line = line.decode().rstrip("\r\n")
            tag, _, rest = line.partition(" ")
            m = re.fullmatch(r'LOGIN "(.*)" "(.*)"', rest)
            if m:
                ok = m.groups() == ("alice", "secret")
                self.wfile.write(("%s %s\r\n" % (tag, "OK done" if ok
                                  else "NO bad password")).encode())
            elif rest.upper() == "LOGOUT":
                self.wfile.write(("* BYE\r\n%s OK done\r\n" % tag).encode())
                return
            else:
                self.wfile.write(("%s BAD\r\n" % tag).encode())

socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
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
        echo "PASS: $1"
    else
        echo "FAIL: $1: want $3, got: $out"
        failures=$((failures + 1))
    fi
}

# Its own session: on SIGTERM, saslauthd kills its process group.
mkdir -p "$work/run"
setsid saslauthd/saslauthd -a rimap -O "$host/$port" -m "$work/run" -n 1 -d \
    >"$work/saslauthd.log" 2>&1 &
saslauthd_pid=$!
for _ in $(seq 100); do
    [ -S "$work/run/mux" ] && break
    kill -0 "$saslauthd_pid" 2>/dev/null || break
    sleep 0.1
done
if [ -S "$work/run/mux" ]; then
    echo "PASS: saslauthd starts while DNS is down"
else
    echo "FAIL: saslauthd starts while DNS is down:"
    cat "$work/saslauthd.log"
    exit 1
fi

check "login while DNS is still down" secret NO

echo "127.0.0.1 $host" | sudo tee -a /etc/hosts >/dev/null
python3 "$work/imapd.py" "$port" &
imapd_pid=$!
for _ in $(seq 50); do
    python3 -c "import socket; socket.create_connection(('127.0.0.1', $port))" \
        2>/dev/null && break
    sleep 0.1
done

check "right password once the name resolves" secret OK
check "wrong password once the name resolves" wrong NO

if [ "$failures" -ne 0 ]; then
    echo "--- saslauthd log"
    cat "$work/saslauthd.log"
fi
exit "$failures"
