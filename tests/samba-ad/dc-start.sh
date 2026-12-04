#!/bin/sh
# Provision a throwaway AD domain, add the test user, and run Samba in
# the foreground.  Settings come from the environment (see run.sh).
set -eu

: "${REALM:=SAMDOM.TEST}"
: "${DOMAIN:=SAMDOM}"
: "${ADMIN_PASS:?}"
: "${TEST_USER:=alice}"
: "${TEST_PASS:?}"

rm -f /etc/samba/smb.conf
# Samba's default ("yes") refuses SASL binds over TLS unless they sign or
# seal, and refuses sign or seal over TLS, so no SASL bind works over
# LDAPS.  Windows allows SASL over TLS without a layer; match it.
samba-tool domain provision \
    --realm="$REALM" \
    --domain="$DOMAIN" \
    --host-name=dc1 \
    --server-role=dc \
    --dns-backend=SAMBA_INTERNAL \
    --adminpass="$ADMIN_PASS" \
    --option="ldap server require strong auth = allow_sasl_over_tls"

samba-tool user create "$TEST_USER" "$TEST_PASS"
samba-tool user setexpiry "$TEST_USER" --noexpiry

echo "samba-ad: provisioned $REALM"
exec samba --foreground --no-process-group --debug-stdout --debuglevel=1
