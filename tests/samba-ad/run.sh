#!/bin/bash
# Test the GSS-SPNEGO client against a Samba AD domain controller.
#
#   tests/samba-ad/run.sh [ref ...]
#
# Builds each git ref (default: HEAD) in a Fedora client container,
# starts a Samba AD DC in a second container, and binds to it with
# ldapwhoami -Y GSS-SPNEGO over Kerberos and NTLM, plain LDAP and LDAPS,
# with several security properties.  Prints a table of the results, and
# also writes it to $GITHUB_STEP_SUMMARY when that is set.
#
# Needs docker, or podman run as root (set ENGINE to choose).  Rootless
# podman doesn't work: provisioning chowns sysvol to Samba's idmap range,
# which a rootless user namespace can't map.  Set KEEP=1 to leave the
# containers running afterward.
#
# It reports results; it doesn't judge them yet.  It fails only if the
# setup itself fails.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
top=$(git -C "$here" rev-parse --show-toplevel)
ENGINE=${ENGINE:-$(command -v docker || command -v podman || true)}
[ -n "$ENGINE" ] || { echo "need docker or podman" >&2; exit 2; }

[ $# -gt 0 ] || set -- HEAD

# A per-run suffix, so concurrent runs and KEEP=1 setups don't collide.
prefix=sasl-ad-$$
net=$prefix-net
dc=$prefix-dc
vol=$prefix-samba
env_args=(-e REALM=SAMDOM.TEST -e DOMAIN=SAMDOM -e DC_HOST=dc1.samdom.test
          -e TEST_USER=alice -e TEST_PASS='Sasl-Test-1' -e ADMIN_PASS='Sasl-Admin-1')

work=$(mktemp -d)
remove_dc() {
    $ENGINE rm -f "$dc" >/dev/null 2>&1 || true
    $ENGINE network rm "$net" >/dev/null 2>&1 || true
    $ENGINE volume rm "$vol" >/dev/null 2>&1 || true
}
cleanup() {
    if [ "${KEEP:-}" != 1 ]; then
        remove_dc
        $ENGINE rmi -f "$prefix-dc" "$prefix-client" >/dev/null 2>&1 || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

# One source tarball per ref, named after the ref and its commit.
mkdir "$work/src"
for ref in "$@"; do
    sha=$(git -C "$top" rev-parse --short "$ref^{commit}")
    name=$(printf '%s' "$ref" | tr -c 'A-Za-z0-9._-' '-')-$sha
    git -C "$top" archive --format=tar --prefix="$name/" "$ref" >"$work/src/$name.tar"
done
cp "$here/Dockerfile.client" "$here/build-sasl.sh" "$here/client-tests.sh" "$work/"

echo "=== building images" >&2
$ENGINE build -q -t $prefix-dc -f "$here/Dockerfile.dc" "$here" >/dev/null
$ENGINE build -t $prefix-client -f "$work/Dockerfile.client" "$work" >&2

echo "=== starting the DC" >&2
remove_dc
$ENGINE network create "$net" >/dev/null
# Privileged so Samba can set the NT ACL xattrs on the sysvol share; the
# volume puts /var/lib/samba on a filesystem that supports them.
$ENGINE run -d --name "$dc" --hostname dc1 \
    --network "$net" --network-alias dc1.samdom.test \
    --privileged -v "$vol:/var/lib/samba" \
    "${env_args[@]}" $prefix-dc >/dev/null

[ "${KEEP:-}" = 1 ] && echo "=== KEEP=1: containers are $dc, network $net, volume $vol" >&2
echo "=== running the binds" >&2
if ! $ENGINE run --rm --network "$net" "${env_args[@]}" \
        $prefix-client client-tests.sh >"$work/results.tsv"; then
    echo "=== client failed; DC log:" >&2
    $ENGINE logs "$dc" 2>&1 | tail -50 >&2
    exit 1
fi

# Plain table to stdout.
column -t -s $'\t' -N BUILD,AUTH,URL,SECPROPS,RESULT,SSF,DETAIL "$work/results.tsv" \
    2>/dev/null || cat "$work/results.tsv"

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    {
        echo "## GSS-SPNEGO against Samba AD"
        echo
        echo "| Build | Auth | URL | Secprops | Result | SSF | Detail |"
        echo "|---|---|---|---|---|---|---|"
        sed 's/|/\\|/g; s/\t/ | /g; s/^/| /; s/$/ |/' "$work/results.tsv"
    } >>"$GITHUB_STEP_SUMMARY"
fi
