#!/bin/bash
# Bind to the Samba DC with GSS-SPNEGO using each build in /opt, over
# Kerberos and NTLM, plain LDAP and LDAPS, with various security
# properties.  Prints one tab-separated line per bind:
#
#   build  auth  url  secprops  result  ssf  detail
#
# Settings come from the environment (see run.sh).
set -u

: "${REALM:=SAMDOM.TEST}"
: "${DOMAIN:=SAMDOM}"
: "${DC_HOST:=dc1.samdom.test}"
: "${TEST_USER:=alice}"
: "${TEST_PASS:?}"

work=$(mktemp -d)

export KRB5_CONFIG=$work/krb5.conf
cat >"$KRB5_CONFIG" <<EOF
[libdefaults]
    default_realm = $REALM
    dns_lookup_kdc = false
    dns_lookup_realm = false
    rdns = false
    dns_canonicalize_hostname = false
[realms]
    $REALM = {
        kdc = $DC_HOST
    }
[domain_realm]
    .${DC_HOST#*.} = $REALM
    ${DC_HOST#*.} = $REALM
EOF

# Samba's LDAPS certificate is self-signed.
export LDAPTLS_REQCERT=never

# Wait for the DC to answer (provisioning takes a while).
for i in $(seq 1 120); do
    if ldapsearch -x -H "ldap://$DC_HOST" -s base -b "" >/dev/null 2>&1; then
        break
    fi
    if [ "$i" = 120 ]; then
        echo "samba-ad: DC never answered on ldap://$DC_HOST" >&2
        exit 2
    fi
    sleep 5
done

bind() {
    local build=$1 auth=$2 url=$3 secprops=$4
    local out rc ssf detail result
    local args=(-H "$url" -Y GSS-SPNEGO -N)
    [ -n "$secprops" ] && args+=(-O "$secprops")

    out=$(LD_LIBRARY_PATH=/opt/$build/lib SASL_PLUGINDIR=/opt/$build/lib/sasl2 \
          timeout 30 ldapwhoami "${args[@]}" 2>&1)
    rc=$?
    ssf=$(sed -n 's/^SASL SSF: //p' <<<"$out" | head -1)
    if [ $rc = 0 ] && ! grep -q '^ldap_whoami:' <<<"$out"; then
        result=ok
        detail=$(grep -v '^SASL' <<<"$out" | tail -1)
    else
        # A bind can succeed and the whoami after it still fail, e.g.
        # when the security layer can't decode the reply.
        [ $rc = 0 ] && result="fail(whoami)" || result="fail($rc)"
        detail=$(grep -E 'ldap_sasl_interactive_bind|additional info|ldap_' <<<"$out" \
                 | tr '\n' ' ' | sed 's/  */ /g')
    fi
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$build" "$auth" "$url" "${secprops:-(default)}" "$result" "${ssf:--}" "$detail"
}

matrix() {
    local build=$1 auth=$2 url
    for url in "ldap://$DC_HOST" "ldaps://$DC_HOST"; do
        # maxssf=256: over TLS (SSF 256) that leaves no room for a layer.
        for secprops in "" "maxssf=0" "maxssf=1" "maxssf=256" "minssf=56" \
                        "maxbufsize=0"; do
            bind "$build" "$auth" "$url" "$secprops"
        done
    done
}

# Get a ticket for the test user.  The KDC can come up after LDAP does.
get_ticket() {
    local i
    for i in $(seq 1 24); do
        echo "$TEST_PASS" | kinit "$TEST_USER@$REALM" >/dev/null 2>&1 && return 0
        sleep 5
    done
    echo "samba-ad: kinit $TEST_USER@$REALM never succeeded" >&2
    exit 2
}

for dir in /opt/*/; do
    build=$(basename "$dir")

    # Make sure ldapwhoami loads this build, not Fedora's libsasl2.
    lib=$(LD_LIBRARY_PATH=/opt/$build/lib ldd "$(command -v ldapwhoami)" \
          | awk '/libsasl2/ {print $3}')
    case "$lib" in
        /opt/$build/lib/*) echo "samba-ad: $build uses $lib" >&2 ;;
        *) echo "samba-ad: $build: ldapwhoami loads '$lib', not ours" >&2
           exit 2 ;;
    esac

    # Kerberos.
    export KRB5CCNAME=FILE:$work/ccache
    get_ticket
    matrix "$build" krb5
    kdestroy >/dev/null 2>&1

    # NTLM: no ticket, so SPNEGO can only pick gss-ntlmssp.
    export KRB5CCNAME=FILE:$work/no-ccache
    export NTLM_USER_FILE=$work/ntlm-users
    echo "$DOMAIN:$TEST_USER:$TEST_PASS" >"$NTLM_USER_FILE"
    USER=$TEST_USER LOGNAME=$TEST_USER matrix "$build" ntlm
    unset NTLM_USER_FILE
done

rm -rf "$work"
