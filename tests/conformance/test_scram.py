"""SCRAM (RFC 5802, RFC 7677) wire-level conformance tests.

The Python side computes every SCRAM value independently (sasltest.Scram),
so a passing exchange shows the library agrees with the RFC construction,
not just with itself.

Server tests run against SCRAM-SHA-256 (RFC 7677).  The mechanism-variant
tests check that every SCRAM variant the build offers completes a correct
exchange.
"""

import os

import unittest

from sasltest import (SaslTestCase, Scram, b64, config_defined, known_bug,
                      parse_attrs, saslprep, scram_escape, spec, unb64)

MECH = "SCRAM-SHA-256"
# Built with ICU: the "saslprep" option defaults to full SASLprep ("icu").
# Without it the default is "raw", the old, non-conforming behaviour.
ICU = config_defined("HAVE_ICU")
USER = "alice"
PASSWORD = "pencil"
USERS = {USER: PASSWORD, "bob": "hunter2"}
CB_NAME = "tls-exporter"
CB_DATA = bytes(range(32))


def new_nonce():
    return b64(os.urandom(18))


class ScramPeer:
    """Plays the client side of SCRAM against the library's server.

    Builds each message from parts so tests can corrupt one field at a time.
    """

    def __init__(self, server, mech=MECH, user=USER, password=PASSWORD,
                 gs2_header="n,,", cbind_data=b"", cnonce=None):
        self.server = server
        self.mech = mech
        self.scram = Scram(mech, password)
        self.user = user
        self.gs2_header = gs2_header
        self.cbind_data = cbind_data
        self.cnonce = cnonce if cnonce is not None else new_nonce()

    def client_first_bare(self):
        return "n=%s,r=%s" % (scram_escape(self.user), self.cnonce)

    def first(self, client_first=None):
        """Send client-first; return the server's Result."""
        if client_first is None:
            client_first = self.gs2_header + self.client_first_bare()
        self.sent_first = client_first
        r = self.server.start(client_first.encode("utf-8"))
        if r.cont:
            self.server_first = r.out.decode("utf-8")
            attrs = dict(parse_attrs(self.server_first))
            self.nonce = attrs["r"]
            self.salt = unb64(attrs["s"])
            self.iterations = int(attrs["i"])
        return r

    def final(self, channel_binding=None, nonce=None, proof=None,
              extra="", password_scram=None, extension=""):
        """Send client-final; return the server's Result.

        Any argument overrides the correct value, to send a bad message.
        extension is appended before the proof (e.g. ",x=1").
        """
        cb = channel_binding
        if cb is None:
            cb = b64(self.gs2_header.encode("utf-8") + self.cbind_data)
        nonce = self.nonce if nonce is None else nonce
        without_proof = "c=%s,r=%s%s" % (cb, nonce, extension)
        bare = self.sent_first[len(self.gs2_header):]
        self.auth_message = ",".join(
            (bare, self.server_first, without_proof)).encode("utf-8")
        scram = password_scram or self.scram
        if proof is None:
            proof = scram.client_proof(self.salt, self.iterations,
                                       self.auth_message)
        message = without_proof + ",p=" + b64(proof) + extra
        return self.server.step(message.encode("utf-8"))

    def expected_verifier(self):
        return "v=" + b64(self.scram.server_signature(
            self.salt, self.iterations, self.auth_message))


class SuccessDataMixin:
    """Run servers as for a protocol that carries data with success."""

    def server(self, mech, **kw):
        kw.setdefault("success_data", True)
        return super().server(mech, **kw)


class ScramServer(SuccessDataMixin, SaslTestCase):

    def setUp(self):
        super().setUp()
        self.require_mech(MECH)

    def peer(self, server=None, **kw):
        return ScramPeer(server or self.server(MECH, users=USERS), **kw)

    # --- a correct exchange ---

    @spec("RFC 5802", "3", "MUST", "server accepts a correct ClientProof")
    @spec("RFC 7677", "3", "MUST", "SCRAM-SHA-256 uses SHA-256 throughout")
    def test_valid_exchange(self):
        p = self.peer()
        self.assertContinue(p.first())
        r = p.final()
        self.assertOk(r)
        self.assertEqual(r.user, USER.encode())

    @spec("RFC 5802", "5.1", "MUST", "server-final carries v=ServerSignature")
    def test_server_signature(self):
        p = self.peer()
        p.first()
        r = p.final()
        self.assertOk(r)
        self.assertEqual(r.out.decode(), p.expected_verifier())

    @spec("RFC 4422", "5", "MUST",
          "without success data, the server sends v= as a final challenge")
    def test_server_final_as_challenge(self):
        p = self.peer(self.server(MECH, users=USERS, success_data=False))
        p.first()
        r = p.final()
        self.assertContinue(r)
        self.assertEqual(r.out.decode(), p.expected_verifier())
        r = p.server.step(b"")
        self.assertOk(r)
        self.assertFalse(r.out)

    @spec("RFC 5802", "5.1", "MUST",
          "the server nonce starts with the client nonce and extends it")
    def test_server_nonce_extends_client_nonce(self):
        p = self.peer()
        p.first()
        self.assertTrue(p.nonce.startswith(p.cnonce))
        self.assertGreater(len(p.nonce), len(p.cnonce))

    @spec("RFC 5802", "7", "ABNF", "server-first is r=,s=,i= in that order")
    def test_server_first_syntax(self):
        p = self.peer()
        p.first()
        self.assertEqual([a for a, _ in parse_attrs(p.server_first)][:3],
                         ["r", "s", "i"])
        self.assertTrue(p.salt)

    @spec("RFC 7677", "4", "SHOULD",
          "the server announces an iteration count of at least 4096")
    def test_default_iteration_count(self):
        p = self.peer()
        p.first()
        self.assertGreaterEqual(p.iterations, 4096)

    @spec("RFC 5802", "7", "ABNF", 'iteration-count = "i=" posit-number')
    def test_iteration_count_never_zero(self):
        server = self.server(MECH, users=USERS,
                             opts={"scram_iteration_counter": "0"})
        p = self.peer(server)
        p.first()
        self.assertGreater(p.iterations, 0)

    @spec("RFC 7677", "4", "SHOULD",
          "the server announces at least 4096, whatever is configured")
    def test_configured_iteration_count_bounds(self):
        # -1 used to wrap to 4294967295; 100 was announced as is.
        for configured in ("-1", "100", "4294971392", "4096x"):
            server = self.server(MECH, users=USERS,
                                 opts={"scram_iteration_counter": configured})
            p = self.peer(server)
            p.first()
            self.assertEqual(p.iterations, 4096, "configured %r" % configured)

    # --- authentication failures ---

    @spec("RFC 5802", "3", "MUST", "server rejects a ClientProof for the wrong password")
    def test_wrong_password(self):
        p = self.peer()
        p.first()
        self.assertFailed(p.final(password_scram=Scram(MECH, "wrong")))

    @spec("RFC 5802", "3", "MUST", "server rejects a corrupted ClientProof")
    def test_corrupted_proof(self):
        p = self.peer()
        p.first()
        good = p.scram.client_proof(p.salt, p.iterations, b"")  # right length
        self.assertFailed(p.final(proof=bytes(b ^ 1 for b in good)))

    @spec("RFC 5802", "5.1", "MUST", "client-final nonce must equal the combined nonce")
    def test_nonce_mismatch(self):
        p = self.peer()
        p.first()
        self.assertFailed(p.final(nonce=p.nonce + "x"))

    @spec("RFC 5802", "5.1", "MUST", "unknown user fails")
    def test_unknown_user(self):
        p = self.peer(user="mallory")
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    # --- client-first syntax ---

    @spec("RFC 5802", "5.1", "MUST", "server fails on a mandatory extension (m=)")
    def test_mandatory_extension_rejected(self):
        p = self.peer()
        self.assertFailed(p.first("n,,m=ext,n=alice,r=" + p.cnonce))

    @spec("RFC 5802", "5.1", "MUST",
          "'=' in saslname not followed by 2C or 3D fails")
    def test_invalid_username_escape(self):
        p = self.peer()
        self.assertFailed(p.first("n,,n=al=41ice,r=" + p.cnonce))

    @spec("RFC 5802", "7", "ABNF", "gs2-cbind-flag is p=, n or y")
    def test_unknown_gs2_flag(self):
        p = self.peer()
        self.assertFailed(p.first("x,,n=alice,r=" + p.cnonce))

    @spec("RFC 5802", "7", "ABNF", "authzid with no terminating client-first fields")
    def test_truncated_after_authzid(self):
        # Regression test for a one-byte over-read (finding H1), visible
        # only with --enable-sanitizers.
        p = self.peer()
        self.assertFailed(p.first("n,a=abcdef,"))

    @spec("RFC 5802", "7", "ABNF", "GS2 header with no client-first fields")
    def test_truncated_after_gs2_header(self):
        # The same over-read through a header without an authzid.  The
        # server rejects input under 10 bytes first, so use a p= header.
        p = self.peer()
        self.assertFailed(p.first("p=tls-unique,,"))

    @spec("RFC 5802", "7", "ABNF", "authzid = \"a=\" saslname, saslname = 1*(...)")
    def test_empty_authzid_rejected(self):
        p = self.peer(gs2_header="n,a=,")
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    @spec("RFC 5802", "7", "ABNF", "c-nonce = printable (%x21-2B / %x2D-7E)")
    def test_nonprintable_nonce_rejected(self):
        p = self.peer(cnonce="abc\x01def")
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    @spec("RFC 4422", "5", "MUST",
          "without an initial response, the server sends an empty challenge")
    def test_no_initial_response(self):
        server = self.server(MECH, users=USERS)
        r = server.start(None)
        self.assertContinue(r)
        self.assertEqual(r.out or b"", b"")

    @spec("RFC 4422", "3.3", "MUST",
          "a NULL step is an empty response, not a missing one")
    def test_null_step_same_as_empty(self):
        results = []
        for response in (None, b""):
            server = self.server(MECH, users=USERS)
            self.assertContinue(server.start(None))
            r = server.step(response)
            results.append((r.name, r.out))
        self.assertEqual(results[0], results[1])

    @spec("RFC 5802", "5.1", "MUST",
          "unknown optional extensions in client-first MUST be ignored")
    def test_client_first_extension_ignored(self):
        p = self.peer()
        self.assertContinue(p.first("n,,n=alice,r=%s,x=ext" % p.cnonce))
        self.assertOk(p.final())

    # --- client-final syntax ---

    @spec("RFC 5802", "5.1", "MUST",
          "unknown optional extensions in client-final MUST be ignored")
    def test_client_final_extension_ignored(self):
        p = self.peer()
        p.first()
        self.assertOk(p.final(extension=",x=ext"))

    @spec("RFC 5802", "7", "ABNF", "proof is the last attribute of client-final")
    def test_data_after_proof_rejected(self):
        p = self.peer()
        p.first()
        self.assertFailed(p.final(extra=",x=1"))

    # --- authorization identity ---

    @spec("RFC 5802", "5.1", "MUST", "a= equal to the username is accepted")
    def test_authzid_same_as_user(self):
        p = self.peer(gs2_header="n,a=alice,")
        p.first()
        r = p.final()
        self.assertOk(r)
        self.assertEqual(r.user, b"alice")

    @spec("RFC 5802", "5.1", "MUST", "a= requires authorization to act as that identity")
    def test_authzid_not_permitted(self):
        p = self.peer(gs2_header="n,a=bob,")
        p.first()
        self.assertFailed(p.final())

    @spec("RFC 5802", "5.1", "MUST", "a= is honored when authorized")
    def test_authzid_permitted(self):
        server = self.server(MECH, users=USERS, proxies=[("alice", "bob")])
        p = self.peer(server, gs2_header="n,a=bob,")
        p.first()
        r = p.final()
        self.assertOk(r)
        self.assertEqual(r.user, b"bob")
        self.assertEqual(r.authuser, b"alice")

    @spec("RFC 5802", "5.1", "MUST", "a= values are unescaped (=2C, =3D)")
    def test_authzid_escaping(self):
        server = self.server(MECH, users=USERS, proxies=[("alice", "b,o=b")])
        p = self.peer(server, gs2_header="n,a=b=2Co=3Db,")
        p.first()
        r = p.final()
        self.assertOk(r)
        self.assertEqual(r.user, b"b,o=b")


class ScramServerChannelBinding(SuccessDataMixin, SaslTestCase):

    def setUp(self):
        super().setUp()
        self.require_mech(MECH)

    def cb_server(self, mech=MECH + "-PLUS", critical=False, data=CB_DATA):
        return self.server(mech, users=USERS, cbinding=(CB_NAME, data),
                           critical=critical)

    @spec("RFC 5802", "6", "MUST", "server with channel binding offers the -PLUS variant")
    def test_plus_advertised(self):
        s = self.cb_server()
        self.assertIn(MECH + "-PLUS", s.mechs)
        self.assertIn(MECH, s.mechs)

    @spec("RFC 5801", "5", "MUST",
          "when binding is required, only the -PLUS variant is advertised")
    def test_only_plus_when_critical(self):
        s = self.cb_server(critical=True)
        self.assertIn(MECH + "-PLUS", s.mechs)
        self.assertNotIn(MECH, s.mechs)

    @spec("RFC 5802", "6", "MUST", "p= with the correct binding data succeeds")
    def test_p_matching_binding(self):
        p = ScramPeer(self.cb_server(), mech=MECH + "-PLUS",
                      gs2_header="p=%s,," % CB_NAME, cbind_data=CB_DATA)
        self.assertContinue(p.first())
        self.assertOk(p.final())

    @spec("RFC 5802", "6", "MUST",
          "a binding type the server doesn't have fails, and is reported "
          "as unsupported rather than as a mismatch")
    def test_p_unsupported_type(self):
        p = ScramPeer(self.cb_server(), mech=MECH + "-PLUS",
                      gs2_header="p=tls-unique,,", cbind_data=CB_DATA)
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)
        self.assertRegex(r.detail or "", r"(?i)unsupported.*tls-unique")

    @spec("RFC 5802", "6", "MUST", "server MUST validate c= against its own binding data")
    def test_p_mismatched_binding(self):
        p = ScramPeer(self.cb_server(), mech=MECH + "-PLUS",
                      gs2_header="p=%s,," % CB_NAME, cbind_data=b"\xff" * 32)
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    @spec("RFC 5802", "6", "MUST", "p= fails when the server has no binding data")
    def test_p_without_server_binding(self):
        server = self.server(MECH, users=USERS)
        p = ScramPeer(server, gs2_header="p=%s,," % CB_NAME, cbind_data=CB_DATA)
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    @spec("RFC 5802", "6", "MUST",
          "server MUST fail if the client sent y and the server supports binding")
    def test_y_downgrade_detected(self):
        p = ScramPeer(self.cb_server(mech=MECH), gs2_header="y,,")
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    @spec("RFC 5802", "7", "ABNF", 'cb-name = 1*(ALPHA / DIGIT / "." / "-")')
    def test_invalid_cb_name(self):
        # The server has a binding with exactly this name, so only the
        # syntax check can reject it.
        server = self.server(MECH + "-PLUS", users=USERS, cbinding=("bad_name", CB_DATA))
        p = ScramPeer(server, mech=MECH + "-PLUS", gs2_header="p=bad_name,,", cbind_data=CB_DATA)
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    @spec("RFC 5802", "6", "MUST", "y is accepted when the server has no binding")
    def test_y_without_server_binding(self):
        p = ScramPeer(self.server(MECH, users=USERS), gs2_header="y,,")
        p.first()
        self.assertOk(p.final())

    @spec("RFC 5801", "5", "MUST", "n is rejected when binding is required")
    def test_n_rejected_when_critical(self):
        p = ScramPeer(self.cb_server(mech=MECH + "-PLUS", critical=True))
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)

    @spec("RFC 5802", "6", "MUST", "c= must exactly match the gs2 header sent")
    def test_c_header_mismatch(self):
        p = ScramPeer(self.server(MECH, users=USERS))
        p.first()
        self.assertFailed(p.final(channel_binding=b64(b"y,,")))

    @spec("RFC 5802", "7", "MUST", "cbind-data MUST be absent for y or n")
    def test_c_trailing_data_with_n(self):
        p = ScramPeer(self.server(MECH, users=USERS))
        p.first()
        self.assertFailed(p.final(channel_binding=b64(b"n,,JUNK")))

    @spec("RFC 5802", "7", "MUST", "cbind-data MUST be absent for y or n")
    def test_c_trailing_data_with_y(self):
        p = ScramPeer(self.server(MECH, users=USERS), gs2_header="y,,")
        p.first()
        self.assertFailed(p.final(channel_binding=b64(b"y,,JUNK")))

    @spec("RFC 5802", "6", "INTEROP",
          "p under the plain name is still accepted: older Cyrus SASL clients "
          "report the plain name while binding the channel")
    def test_p_under_plain_name_tolerated(self):
        p = ScramPeer(self.cb_server(mech=MECH), mech=MECH,
                      gs2_header="p=%s,," % CB_NAME, cbind_data=CB_DATA)
        self.assertContinue(p.first())
        self.assertOk(p.final())

    @spec("RFC 5802", "6", "MUST",
          "the -PLUS variant is the channel-binding variant; n under -PLUS is inconsistent")
    def test_n_under_plus_name(self):
        p = ScramPeer(self.cb_server(mech=MECH + "-PLUS"), mech=MECH + "-PLUS")
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r)


class ScramVariants(SuccessDataMixin, SaslTestCase):
    """Every SCRAM variant the build offers completes a correct exchange."""

    def run_variant(self, mech):
        server = self.server(mech, users=USERS)
        if mech not in server.mechs:
            self.skipTest("%s not available in this build" % mech)
        p = ScramPeer(server, mech=mech)
        self.assertContinue(p.first())
        r = p.final()
        self.assertOk(r)
        self.assertEqual(r.out.decode(), p.expected_verifier())

    @spec("RFC 5802", "5", "MUST", "SCRAM-SHA-1 exchange matches RFC 5802")
    def test_sha1(self):
        self.run_variant("SCRAM-SHA-1")

    @spec("RFC 7677", "3", "MUST", "SCRAM-SHA-256 exchange matches RFC 7677")
    def test_sha256(self):
        self.run_variant("SCRAM-SHA-256")

    @spec("RFC 5802", "10", "MUST",
          "SCRAM-SHA-224 isn't registered with IANA, and isn't offered")
    def test_sha224_not_offered(self):
        server = self.server(MECH, users=USERS)
        self.assertNotIn("SCRAM-SHA-224", server.mechs)
        self.assertNotIn("SCRAM-SHA-224-PLUS", server.mechs)

    @spec("RFC 5802", "5", "INTEROP", "SCRAM-SHA-384 follows the RFC 5802 construction")
    def test_sha384(self):
        self.run_variant("SCRAM-SHA-384")

    @spec("RFC 5802", "5", "INTEROP", "SCRAM-SHA-512 follows the RFC 5802 construction")
    def test_sha512(self):
        self.run_variant("SCRAM-SHA-512")


class ScramClientHelpers(SaslTestCase):
    """Helpers for tests where the Python side plays the SCRAM server and
    the library is the client.  Has no tests of its own, so other modules
    can reuse it without re-running ScramClient's tests."""

    def setUp(self):
        super().setUp()
        self.require_mech(MECH)

    def start(self, mechlist=MECH, **kw):
        kw.setdefault("authname", USER)
        kw.setdefault("password", PASSWORD)
        c = self.client(mechlist, **kw)
        self.assertContinue(c.first)
        self.client_first = c.first.out.decode("utf-8")
        flag_end = self.client_first.index(",")
        authz_end = self.client_first.index(",", flag_end + 1)
        self.gs2_header = self.client_first[:authz_end + 1]
        self.bare = self.client_first[authz_end + 1:]
        self.cnonce = dict(parse_attrs(self.bare))["r"]
        return c

    def server_first(self, c, nonce=None, salt=b"saltsaltsalt", iterations=4096,
                     extra="", iterations_text=None):
        self.nonce = nonce if nonce is not None else self.cnonce + new_nonce()
        self.salt, self.iterations = salt, iterations
        self.sfirst = "r=%s,s=%s,i=%s%s" % (
            self.nonce, b64(salt),
            iterations_text if iterations_text is not None else str(iterations), extra)
        return c.step(self.sfirst.encode("utf-8"))

    def check_final(self, result, mech=MECH, cbind_data=b""):
        """Verify the client-final message and return the AuthMessage."""
        attrs = parse_attrs(result.out)
        names = [a for a, _ in attrs]
        self.assertEqual(names[0], "c")
        self.assertEqual(names[-1], "p")
        values = dict(attrs)
        self.assertEqual(unb64(values["c"]),
                         self.gs2_header.encode() + cbind_data)
        self.assertEqual(values["r"], self.nonce)
        without_proof = result.out.decode()[:result.out.decode().rindex(",p=")]
        auth = ",".join((self.bare, self.sfirst, without_proof)).encode()
        scram = Scram(mech, PASSWORD)
        expected = scram.client_proof(self.salt, self.iterations, auth)
        self.assertEqual(unb64(values["p"]), expected, "ClientProof mismatch")
        return scram, auth

    def verifier(self, scram, auth):
        return "v=" + b64(scram.server_signature(self.salt, self.iterations, auth))


class ScramClient(ScramClientHelpers):
    """The Python side plays the server; the library is the client."""

    # --- message construction ---

    @spec("RFC 5802", "7", "ABNF", "client-first is gs2-header n=user,r=nonce")
    def test_client_first_syntax(self):
        self.start()
        self.assertEqual(self.gs2_header, "n,,")
        self.assertEqual([a for a, _ in parse_attrs(self.bare)], ["n", "r"])
        self.assertEqual(dict(parse_attrs(self.bare))["n"], USER)

    @spec("RFC 5802", "7", "ABNF", "c-nonce = printable, no comma")
    def test_client_nonce_printable(self):
        self.start()
        self.assertTrue(self.cnonce)
        for ch in self.cnonce:
            self.assertTrue(0x21 <= ord(ch) <= 0x7e and ch != ",",
                            "non-printable nonce character %r" % ch)

    @spec("RFC 5802", "5.1", "MUST", "username escapes ',' as =2C and '=' as =3D")
    def test_username_escaping(self):
        self.start(authname="a,b=c")
        self.assertEqual(dict(parse_attrs(self.bare))["n"], "a=2Cb=3Dc")

    @spec("RFC 5802", "5.1", "MUST", "authzid is sent as a= in the gs2 header")
    def test_authzid_in_header(self):
        self.start(authzid="admin")
        self.assertEqual(self.gs2_header, "n,a=admin,")

    @spec("RFC 5802", "3", "MUST", "client computes the RFC 5802 ClientProof")
    def test_client_proof(self):
        c = self.start()
        r = self.server_first(c)
        self.assertContinue(r)
        self.check_final(r)

    # --- mutual authentication ---

    @spec("RFC 5802", "5.1", "MUST", "client succeeds on a correct ServerSignature")
    def test_valid_exchange(self):
        c = self.start()
        r = self.server_first(c)
        scram, auth = self.check_final(r)
        self.assertOk(c.step(self.verifier(scram, auth).encode()))

    @spec("RFC 5802", "5.1", "MUST", "client MUST verify ServerSignature")
    def test_bad_server_signature(self):
        c = self.start()
        r = self.server_first(c)
        self.check_final(r)
        self.assertFailed(c.step(("v=" + b64(b"\0" * 32)).encode()))

    @spec("RFC 5802", "5.1", "MUST", "client fails on a server-error (e=)")
    def test_server_error(self):
        c = self.start()
        self.server_first(c)
        self.assertFailed(c.step(b"e=other-error"))

    @spec("RFC 5802", "5.1", "MUST", "client fails when the server nonce doesn't extend its own")
    def test_server_nonce_not_prefixed(self):
        c = self.start()
        self.assertFailed(self.server_first(c, nonce=new_nonce() + new_nonce()))

    @spec("RFC 5802", "7", "ABNF", "s-nonce = printable")
    def test_server_nonce_not_printable(self):
        c = self.start()
        self.assertFailed(self.server_first(c, nonce=self.cnonce + "abc\x01def"))

    @spec("RFC 5802", "5.1", "MUST", "client fails on a mandatory extension (m=)")
    def test_mandatory_extension(self):
        c = self.start()
        nonce = self.cnonce + new_nonce()
        r = c.step(("m=ext,r=%s,s=%s,i=4096" % (nonce, b64(b"salt"))).encode())
        self.assertFailed(r)

    @spec("RFC 5802", "5.1", "MUST",
          "unknown optional extensions in server-first MUST be ignored")
    def test_server_first_extension_ignored(self):
        c = self.start()
        r = self.server_first(c, extra=",x=ext")
        self.assertContinue(r)
        scram, auth = self.check_final(r)
        self.assertOk(c.step(self.verifier(scram, auth).encode()))

    @spec("RFC 5802", "5.1", "MUST", "unknown optional extensions MUST be ignored")
    def test_server_final_extension_ignored(self):
        c = self.start()
        r = self.server_first(c)
        scram, auth = self.check_final(r)
        self.assertOk(c.step((self.verifier(scram, auth) + ",x=1").encode()))

    @spec("RFC 5802", "5.1", "INTEROP", "client accepts a large iteration count")
    def test_large_iteration_count(self):
        c = self.start()
        r = self.server_first(c, iterations=100000)
        self.assertContinue(r)
        scram, auth = self.check_final(r)
        self.assertOk(c.step(self.verifier(scram, auth).encode()))

    @spec("RFC 5802", "7", "ABNF", 'iteration-count = "i=" posit-number')
    def test_iteration_count_syntax(self):
        # A sign, a leading zero, and a value that used to be truncated to
        # 4096 (2**32 + 4096) on LP64.
        for text in ("+4096", "04096", " 4096", "4294971392"):
            c = self.start()
            self.assertFailed(self.server_first(c, iterations_text=text),
                              "client accepted i=%s" % text)
            c.close()

    @spec("RFC 4422", "3.6", "MUST",
          "data after the exchange is complete is a protocol error")
    def test_data_after_success(self):
        c = self.start()
        r = self.server_first(c)
        scram, auth = self.check_final(r)
        self.assertOk(c.step(self.verifier(scram, auth).encode()))
        self.assertFailed(c.step(b"more"))

    # --- channel binding ---

    @spec("RFC 5802", "6", "MUST", "client with binding data picks -PLUS and sends p=")
    def test_selects_plus(self):
        mech = MECH + "-PLUS"
        c = self.start("%s %s" % (MECH, mech), cbinding=(CB_NAME, CB_DATA))
        self.assertEqual(self.gs2_header, "p=%s,," % CB_NAME)
        r = self.server_first(c)
        scram, auth = self.check_final(r, mech=mech, cbind_data=CB_DATA)
        self.assertOk(c.step(self.verifier(scram, auth).encode()))

    @spec("RFC 5801", "5", "MUST",
          "client MUST use p with the PLUS variant, and so names that variant")
    def test_plus_name_reported(self):
        c = self.start("%s %s-PLUS" % (MECH, MECH), cbinding=(CB_NAME, CB_DATA))
        self.assertEqual(self.gs2_header, "p=%s,," % CB_NAME)
        self.assertEqual(c.first.mech, MECH + "-PLUS")

    @spec("RFC 5802", "6", "MUST",
          "client with binding data sends y when the server offers no -PLUS")
    def test_y_when_no_plus_offered(self):
        self.start("%s SCRAM-SHA-1" % MECH, cbinding=(CB_NAME, CB_DATA))
        self.assertEqual(self.gs2_header, "y,,")

    @spec("RFC 5801", "5", "MUST NOT",
          "client that supports binding MUST NOT send n when the server appears not to")
    def test_y_with_single_mechanism(self):
        self.start(MECH, cbinding=(CB_NAME, CB_DATA))
        self.assertEqual(self.gs2_header, "y,,")

    @spec("RFC 5801", "5", "MUST",
          "a client that requires binding uses p, and names the -PLUS variant")
    def test_critical_binding_uses_plus_name(self):
        c = self.start(MECH, cbinding=(CB_NAME, CB_DATA), critical=True)
        self.assertEqual(self.gs2_header, "p=%s,," % CB_NAME)
        self.assertEqual(c.first.mech, MECH + "-PLUS")

    @spec("RFC 5802", "6", "MUST", "client without binding data sends n")
    def test_n_without_binding(self):
        self.start("%s %s-PLUS" % (MECH, MECH))
        self.assertEqual(self.gs2_header, "n,,")


# Password and username whose SASLprep output differs from the input:
# U+00AD SOFT HYPHEN is mapped to nothing, U+2168 ROMAN NUMERAL NINE is
# NFKC-normalized to "IX" (RFC 4013 section 3 examples).
UNPREPARED_PASSWORD = "pen\u00adcil"
UNPREPARED_USER = "\u2168"


class SaslprepHelper(unittest.TestCase):
    """Checks the harness's SASLprep against RFC 4013's examples."""

    def test_rfc4013_examples(self):
        self.assertEqual(saslprep("I\u00adX"), "IX")
        self.assertEqual(saslprep("user"), "user")
        self.assertEqual(saslprep("USER"), "USER")
        self.assertEqual(saslprep("\u00aa"), "a")
        self.assertEqual(saslprep("\u2168"), "IX")
        self.assertRaises(ValueError, saslprep, "\u0007")
        self.assertRaises(ValueError, saslprep, "\u0627\u0031")


class ScramSaslprep(SaslTestCase):
    """RFC 5802 section 2.2: Normalize() MUST be SASLprep, or non-ASCII
    input MUST be refused."""

    def setUp(self):
        super().setUp()
        self.require_mech(MECH)

    @known_bug("I2", "no SASLprep and non-ASCII isn't refused (built without ICU)",
               only_if=not ICU)
    @spec("RFC 5802", "2.2", "MUST",
          "implement SASLprep or disallow non-US-ASCII; a raw proof can't match either")
    def test_server_rejects_unprepared_proof(self):
        # A conforming server either prepares the stored password (so a
        # proof over the raw string can't match) or refuses non-ASCII.
        server = self.server(MECH, users={USER: UNPREPARED_PASSWORD},
                             success_data=True)
        p = ScramPeer(server, password=UNPREPARED_PASSWORD)
        r = p.first()
        if r.cont:
            r = p.final()
        self.assertFailed(r, "proof over the unprepared password was accepted")

    @known_bug("I2", "no SASLprep and non-ASCII isn't refused (built without ICU)",
               only_if=not ICU)
    @spec("RFC 5802", "2.2", "MUST",
          "client implements SASLprep or disallows non-US-ASCII in the password")
    def test_client_prepares_password(self):
        c = self.client(MECH, authname=USER, password=UNPREPARED_PASSWORD)
        if c.first.failed:
            return  # refusing non-ASCII is also conforming
        bare = c.first.out.decode()[3:]
        cnonce = dict(parse_attrs(bare))["r"]
        salt, iterations = b"saltsaltsalt", 4096
        sfirst = "r=%s,s=%s,i=%d" % (cnonce + new_nonce(), b64(salt), iterations)
        r = c.step(sfirst.encode())
        if r.failed:
            return
        out = r.out.decode()
        without_proof = out[:out.rindex(",p=")]
        auth = ",".join((bare, sfirst, without_proof)).encode()
        expected = Scram(MECH, saslprep(UNPREPARED_PASSWORD)).client_proof(
            salt, iterations, auth)
        self.assertEqual(unb64(dict(parse_attrs(out))["p"]), expected,
                         "client proof isn't over the SASLprep'd password")

    @known_bug("I2", "no SASLprep and non-ASCII isn't refused (built without ICU)",
               only_if=not ICU)
    @spec("RFC 5802", "5.1", "SHOULD", "client prepares the username with SASLprep")
    def test_client_prepares_username(self):
        c = self.client(MECH, authname=UNPREPARED_USER, password=PASSWORD)
        if c.first.failed:
            return  # refusing non-ASCII is also conforming
        n = dict(parse_attrs(c.first.out.decode()[3:]))["n"]
        self.assertEqual(n, saslprep(UNPREPARED_USER))


class ScramSaslprepModes(SuccessDataMixin, SaslTestCase):
    """The "saslprep" option: "icu" (SASLprep), "ascii" (refuse non-ASCII)
    or "raw" (octets as given)."""

    def setUp(self):
        super().setUp()
        self.require_mech(MECH)

    def require_icu(self):
        if not ICU:
            self.skipTest("built without ICU")

    def exchange(self, users, user=USER, password=PASSWORD, opts=None):
        p = ScramPeer(self.server(MECH, users=users, opts=opts),
                      user=user, password=password)
        r = p.first()
        if r.cont:
            r = p.final()
        return r

    def client_final(self, password, opts=None):
        """Run the library's client up to client-final."""
        c = self.client(MECH, authname=USER, password=password, opts=opts)
        self.assertContinue(c.first)
        bare = c.first.out.decode()[3:]
        cnonce = dict(parse_attrs(bare))["r"]
        sfirst = "r=%s,s=%s,i=4096" % (cnonce + new_nonce(), b64(b"saltsaltsalt"))
        return c.step(sfirst.encode())

    # --- icu ---

    @spec("RFC 5802", "2.2", "MUST",
          "the server prepares the stored password; a proof over the "
          "SASLprep'd password succeeds")
    def test_icu_prepared_password_accepted(self):
        self.require_icu()
        r = self.exchange({USER: UNPREPARED_PASSWORD},
                          password=saslprep(UNPREPARED_PASSWORD))
        self.assertOk(r)

    @spec("RFC 5802", "5.1", "MUST",
          "the server prepares the username before looking it up")
    def test_icu_username_prepared(self):
        self.require_icu()
        r = self.exchange({saslprep(UNPREPARED_USER): PASSWORD},
                          user=UNPREPARED_USER)
        self.assertOk(r)

    @spec("RFC 4013", "2.3", "MUST",
          "a username with a prohibited character is refused")
    def test_icu_prohibited_username_refused(self):
        self.require_icu()
        self.assertFailed(self.exchange(USERS, user="al\u0007ice"))

    @spec("RFC 4013", "2.3", "MUST",
          "the client refuses a password with a prohibited character")
    def test_icu_client_refuses_prohibited_password(self):
        self.require_icu()
        self.assertFailed(self.client_final("pen\u0007cil"))

    @spec("RFC 5802", "2.2", "MUST",
          "\"icu\" in a build without ICU fails rather than skipping SASLprep")
    def test_icu_without_icu_fails(self):
        if ICU:
            self.skipTest("built with ICU")
        self.assertFailed(self.exchange(USERS, opts={"saslprep": "icu"}))

    # --- ascii ---

    @spec("RFC 5802", "2.2", "MUST",
          "\"ascii\" refuses a non-ASCII username")
    def test_ascii_refuses_non_ascii_username(self):
        r = self.exchange({UNPREPARED_USER: PASSWORD}, user=UNPREPARED_USER,
                          opts={"saslprep": "ascii"})
        self.assertFailed(r)

    @spec("RFC 5802", "2.2", "MUST",
          "\"ascii\" refuses a non-ASCII stored password")
    def test_ascii_refuses_non_ascii_password(self):
        r = self.exchange({USER: UNPREPARED_PASSWORD},
                          password=UNPREPARED_PASSWORD,
                          opts={"saslprep": "ascii"})
        self.assertFailed(r)

    @spec("RFC 5802", "2.2", "MUST",
          "\"ascii\" makes the client refuse a non-ASCII password")
    def test_ascii_client_refuses_non_ascii_password(self):
        self.assertFailed(self.client_final(UNPREPARED_PASSWORD,
                                            opts={"saslprep": "ascii"}))

    @spec("RFC 5802", "2.2", "MUST", "\"ascii\" accepts ASCII input")
    def test_ascii_accepts_ascii(self):
        self.assertOk(self.exchange(USERS, opts={"saslprep": "ascii"}))

    # --- raw and errors ---

    @spec("RFC 5802", "2.2", "INTEROP",
          "\"raw\" keeps the old behaviour: the unprepared password matches")
    def test_raw_matches_unprepared(self):
        r = self.exchange({USER: UNPREPARED_PASSWORD},
                          password=UNPREPARED_PASSWORD,
                          opts={"saslprep": "raw"})
        self.assertOk(r)

    @spec("RFC 5802", "2.2", "MUST", "an unknown \"saslprep\" value fails")
    def test_unknown_mode_fails(self):
        self.assertFailed(self.exchange(USERS, opts={"saslprep": "bogus"}))


class ScramStoredSecrets(SaslTestCase):
    """The server authenticating from stored secrets (authPassword, RFC 5803
    layout) instead of a plaintext password."""

    SALT = b"stored-salt-0001"
    ITERATIONS = 4096

    def setUp(self):
        super().setUp()
        self.require_mech(MECH)

    def secret(self, mech=MECH, password=PASSWORD, salt=None, iterations=None):
        return Scram(mech, password).stored_secret(
            mech, salt or self.SALT, iterations or self.ITERATIONS)

    def run_peer(self, secrets, password=PASSWORD):
        server = self.server(MECH, secrets={USER: secrets}, success_data=True)
        p = ScramPeer(server, password=password)
        r = p.first()
        if r.cont:
            r = p.final()
        return p, r

    @spec("RFC 5802", "5.1", "MUST",
          "server authenticates from a stored secret, announcing its salt and count")
    def test_stored_secret(self):
        p, r = self.run_peer([self.secret()])
        self.assertOk(r)
        self.assertEqual(r.user, USER.encode())
        self.assertEqual(p.salt, self.SALT)
        self.assertEqual(p.iterations, self.ITERATIONS)
        self.assertEqual(r.out.decode(), p.expected_verifier())

    @spec("RFC 5802", "5.1", "MUST",
          "a stored secret below the recommended iteration count still works")
    def test_stored_secret_low_iteration_count(self):
        # Secrets stored before the 4096 minimum must keep working.
        p, r = self.run_peer([self.secret(iterations=1000)])
        self.assertOk(r)
        self.assertEqual(p.iterations, 1000)

    @spec("RFC 5802", "5.1", "MUST", "a wrong password fails against a stored secret")
    def test_wrong_password(self):
        p, r = self.run_peer([self.secret()], password="wrong")
        self.assertError(r)

    @spec("RFC 5802", "5.1", "MUST",
          "a stored secret with a malformed salt is skipped for the next one")
    def test_skips_malformed_salt(self):
        # Exercises the path that leaked the skipped entry's salt (finding
        # H6); LeakSanitizer doesn't reliably report that leak.
        mech, rest = self.secret().split("$", 1)
        count, rest = rest.split(":", 1)
        bad = "%s$%s:!!!!$%s" % (mech, count, rest.split("$", 1)[1])
        p, r = self.run_peer([bad, self.secret()])
        self.assertOk(r)
        self.assertEqual(p.salt, self.SALT)

    @spec("RFC 5802", "5.1", "MUST",
          "the secret for this mechanism is chosen among several")
    def test_picks_matching_mechanism(self):
        other = self.secret(mech="SCRAM-SHA-1", salt=b"other-salt-00001")
        p, r = self.run_peer([other, self.secret()])
        self.assertOk(r)
        self.assertEqual(p.salt, self.SALT)

    @spec("RFC 5802", "5.1", "MUST",
          "with no usable secret for this mechanism, authentication fails")
    def test_only_other_mechanism(self):
        server = self.server(MECH, success_data=True, secrets={
            USER: [self.secret(mech="SCRAM-SHA-1")]})
        r = ScramPeer(server).first()
        self.assertError(r, "no usable secret, but the server didn't return an error")

    @spec("RFC 5802", "5.1", "MUST",
          "a malformed stored secret is skipped in favor of a valid one")
    def test_malformed_secret_skipped(self):
        bad = "%s$%d:%s$!!notbase64!!:x" % (MECH, self.ITERATIONS, b64(b"junk"))
        p, r = self.run_peer([bad, self.secret()])
        self.assertOk(r)

    @spec("RFC 5802", "5.1", "MUST",
          "with only malformed secrets, authentication fails")
    def test_only_malformed_secret(self):
        bad = "%s$%d:%s$!!notbase64!!:x" % (MECH, self.ITERATIONS, b64(b"junk"))
        server = self.server(MECH, success_data=True, secrets={USER: [bad]})
        r = ScramPeer(server).first()
        self.assertError(r, "no usable secret, but the server didn't return an error")
