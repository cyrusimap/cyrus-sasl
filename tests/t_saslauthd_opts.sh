#!/bin/sh
# Check the values saslauthd accepts for -t (cache timeout) and -s (cache
# table size).  Option parsing runs before saslauthd needs anything else,
# so every run below ends at the getopt loop or, for an accepted value, at
# the run directory that cannot be created.  No daemon is started.
set -u

saslauthd=../saslauthd/saslauthd
[ -x "$saslauthd" ] || exit 77

tmp=$(mktemp -d) || exit 99
trap 'rm -rf "$tmp"' EXIT
rundir=$tmp/missing/run
failed=0

# A saslauthd that accepts a huge size searches for a prime for a very long
# time: end each run after a few seconds where timeout(1) exists.
limit=
command -v timeout >/dev/null 2>&1 && limit="timeout 10"

# run OPTION VALUE: leaves the exit status in $status, the messages in $out
run() {
    out=$($limit "$saslauthd" -a getpwent -c "$1" "$2" -m "$rundir" 2>&1)
    status=$?
}

# reject OPTION VALUE MESSAGE: exit status 1 with the cache message
reject() {
    run "$1" "$2"
    case $out in
    *"$3"*) found=yes ;;
    *) found=no ;;
    esac
    if [ "$status" != 1 ] || [ "$found" != yes ]; then
        echo "FAIL: $1 '$2' was not rejected with '$3'"
        echo "$out"
        failed=1
    fi
}

# accept OPTION VALUE: gets past option parsing, to the run directory
accept() {
    run "$1" "$2"
    case $out in
    *"can not mkdir"*) found=yes ;;
    *) found=no ;;
    esac
    if [ "$status" != 1 ] || [ "$found" != yes ]; then
        echo "FAIL: $1 '$2' was not accepted"
        echo "$out"
        failed=1
    fi
}

t="cache timeout must be positive"
for v in -1 -60 0 -0 abc 5x '' -2147483648 4294967296 99999999999999999999; do
    reject -t "$v" "$t"
done
for v in 1 60 +5 ' 5' 2147483647; do
    accept -t "$v"
done

s="cache size must be positive and non zero"
for v in -1 -1024 0 -0 abc 5x '' -4294967296 -99999999999999999999; do
    reject -s "$v" "$s"
done
s="cache size is too large"
for v in 2096128 2097152 4194303 4194304 4294967295 4294967296 \
         99999999999999999999; do
    reject -s "$v" "$s"
done
for v in 1 1024 +5 ' 5' 2096127; do
    accept -s "$v"
done

exit $failed
