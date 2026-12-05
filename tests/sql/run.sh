#!/bin/bash
# Test the SQL auxprop plugin against a running MySQL server.
#
#   tests/sql/run.sh
#
# Builds the SQL plugin with MySQL from this tree, creates a database
# and a user in the server, and authenticates with PLAIN through t_srv:
#
#   - over TCP, the right password works and a wrong one doesn't;
#   - with sql_hostnames set to the server's Unix socket, the same (#884);
#   - a socket path after the first entry of sql_hostnames works.
#
# MYSQL_ADMIN_USER, MYSQL_ADMIN_PASSWORD and MYSQL_SOCKET say how to reach
# the server; the defaults suit GitHub's Ubuntu runners.  Needs the mysql
# client and the MySQL client library headers.  Extra configure arguments
# can be given in $CONFIGURE_FLAGS, and configure takes CFLAGS from the
# environment.  Exits nonzero if any check fails.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
work=$(mktemp -d)
admin_user=${MYSQL_ADMIN_USER:-root}
admin_pw=${MYSQL_ADMIN_PASSWORD:-root}
socket=${MYSQL_SOCKET:-/var/run/mysqld/mysqld.sock}
db=sasl_test
dbuser=sasl_test
dbpw=dbsecret

trap 'rm -rf "$work"' EXIT

# --- Build ---------------------------------------------------------------
cd "$top"
if [ ! -x tests/t_srv ]; then
    [ -x configure ] || NOCONFIGURE=1 ./autogen.sh
    # mysql.h lives in its own directory
    CPPFLAGS="${CPPFLAGS:-} $(mysql_config --include)" \
    ./configure --enable-sql --with-mysql --without-pgsql --without-sqlite \
        --without-sqlite3 --without-icu --with-dblib=none ${CONFIGURE_FLAGS:-} \
        >"$work/configure.log" 2>&1 ||
        { tail -40 "$work/configure.log"; exit 1; }
fi
make -j"$(nproc)" >"$work/make.log" 2>&1 || { tail -40 "$work/make.log"; exit 1; }
make -C tests t_srv >>"$work/make.log" 2>&1 || { tail -40 "$work/make.log"; exit 1; }
ls plugins/.libs/libsql.so >/dev/null

# --- Database ------------------------------------------------------------
mysql -u"$admin_user" -p"$admin_pw" -S "$socket" <<EOF
DROP DATABASE IF EXISTS $db;
CREATE DATABASE $db;
CREATE TABLE $db.users (username VARCHAR(64) PRIMARY KEY,
                        password VARCHAR(64) NOT NULL);
INSERT INTO $db.users VALUES ('bob', 'secret');
DROP USER IF EXISTS '$dbuser'@'localhost', '$dbuser'@'127.0.0.1';
CREATE USER '$dbuser'@'localhost' IDENTIFIED BY '$dbpw';
CREATE USER '$dbuser'@'127.0.0.1' IDENTIFIED BY '$dbpw';
GRANT SELECT ON $db.* TO '$dbuser'@'localhost', '$dbuser'@'127.0.0.1';
EOF

# --- Checks --------------------------------------------------------------
fail=0

# auth HOSTNAMES PASSWORD: print the result name of a PLAIN exchange
auth() {
    local resp
    resp=$(printf '\0bob\0%s' "$2" | od -An -tx1 | tr -d ' \n')
    echo "$resp" |
        T_PLUGINDIR="$top/plugins/.libs" "$top/tests/t_srv" -m PLAIN \
            -o auxprop_plugin=sql -o sql_engine=mysql \
            -o "sql_hostnames=$1" -o sql_user=$dbuser -o sql_passwd=$dbpw \
            -o sql_database=$db \
            -o "sql_select=SELECT password FROM users WHERE username = '%u'" |
        sed -n 's/.*"name":"\([A-Z_]*\)".*/\1/p'
}

# check DESCRIPTION HOSTNAMES PASSWORD EXPECT
check() {
    local got
    got=$(auth "$2" "$3")
    if [ "$got" = "$4" ]; then
        echo "ok:   $1"
    else
        echo "FAIL: $1 (got ${got:-nothing}, expected $4)"
        fail=1
    fi
}

check "TCP, right password"           127.0.0.1                  secret SASL_OK
check "TCP, wrong password"           127.0.0.1                  wrong  SASL_BADAUTH
check "socket, right password"        "$socket"                  secret SASL_OK
check "socket, wrong password"        "$socket"                  wrong  SASL_BADAUTH
check "socket after a failed host"    "nonexistent.invalid, $socket" secret SASL_OK

exit $fail
