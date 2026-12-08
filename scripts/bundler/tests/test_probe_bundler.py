"""Offline tests of the bundler acceptance probe: every call goes through a fake transport."""

import contextlib
import http.client
import io
import json
import tempfile
import unittest
import urllib.error
import urllib.request
import urllib.response
from dataclasses import asdict
from email.message import Message
from pathlib import Path
from unittest import mock

from scripts.bundler import probe_bundler as pb

PRECOMPILE_ADDRESS = "0x" + "0" * 37 + "100"
OTHER_PRECOMPILE = "0x000000000000000000000000000000000000000a"
OK_ESTIMATE = {"preVerificationGas": "0xc350", "verificationGasLimit": "0x30d40", "callGasLimit": "0x186a0"}
SENDER_TO_PROFILE = {spec.sender: name for name, spec in pb.PROFILES.items()}
HEX = set("0123456789abcdef")
RPC_URL = "https://bundler.invalid/rpc"
SECRET_URL = "https://bundler.invalid/v2/secret_token_12345?apikey=secret123"
SECRET_FRAGMENTS = ("http", "bundler", "secret", "apikey", "12345")
REAL_OPEN = urllib.request.OpenerDirector.open
#: A signed operation as `--ops-json` carries it: its sender is none of the built-in placeholder profiles.
SIGNED_OPERATION = {
    "sender": "0x" + "c4" * 20,
    "nonce": "0x7",
    "callData": "0xb61d27f6",
    "callGasLimit": "0x186a0",
    "verificationGasLimit": "0x493e0",
    "preVerificationGas": "0xc350",
    "maxFeePerGas": "0x3b9aca00",
    "maxPriorityFeePerGas": "0x3b9aca00",
    "signature": "0x" + "5a" * 64,
}
SIGNED_BIRTH_OPERATION = SIGNED_OPERATION | {
    "nonce": "0x0",
    "factory": "0x" + "fb" * 20,
    "factoryData": "0x5fbfb9cf",
}
AA24_ERROR = {"code": -32500, "message": "AA24 signature error"}


def operation_entry(profile, phase, operation):
    """Return one entry of an `--ops-json` file."""
    return {"profile": profile, "phase": phase, "operation": operation}


def write_operations(test, content):
    """Write `content` (a JSON document, or raw text) to a temporary operations file and return its path."""
    directory = tempfile.TemporaryDirectory()
    test.addCleanup(directory.cleanup)
    path = Path(directory.name) / "ops.json"
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding="utf-8")
    return path


class ScriptedBundler:
    """A transport that serves EntryPoint v0.7, records its calls and answers the estimations from a script."""

    def __init__(self, *answers):
        self.answers, self.calls = list(answers), []

    def __call__(self, method, params):
        self.calls.append((method, params))
        if method == pb.ENTRYPOINTS_METHOD:
            return {"jsonrpc": "2.0", "id": 1, "result": [pb.ENTRYPOINT_V07]}
        return {"jsonrpc": "2.0", "id": 1} | self.answers.pop(0)

    def estimated(self):
        """Return the parameters of every recorded estimation call, in order."""
        return [params for method, params in self.calls if method == pb.ESTIMATE_METHOD]


def patch_open(**kwargs):
    """Patch the one method every urllib opener sends its requests through."""
    return mock.patch.object(urllib.request.OpenerDirector, "open", **kwargs)


def http_response(body):
    """Return a fake urllib response whose read() honours the requested size."""
    response = mock.MagicMock()
    response.__enter__.return_value.read.side_effect = io.BytesIO(body).read
    return response


def http_error(status, body=b""):
    """Return an HTTPError of the given status, and its body stream to observe close()."""
    stream = io.BytesIO(body)
    return urllib.error.HTTPError(RPC_URL, status, "status", Message(), stream), stream


class FakeBundler:
    """A transport that records its calls and answers from a per-(profile, phase) script."""

    def __init__(self, entrypoints=(pb.ENTRYPOINT_V07,), errors=None, estimate=OK_ESTIMATE):
        self.entrypoints, self.errors, self.estimate, self.calls = list(entrypoints), errors or {}, estimate, []

    def __call__(self, method, params):
        self.calls.append((method, params))
        if method == pb.ENTRYPOINTS_METHOD:
            return {"jsonrpc": "2.0", "id": 1, "result": self.entrypoints}
        operation = params[0]
        key = (SENDER_TO_PROFILE[operation["sender"]], "birth" if "factory" in operation else "post_birth")
        if key in self.errors:
            return {"jsonrpc": "2.0", "id": 1, "error": self.errors[key]}
        return {"jsonrpc": "2.0", "id": 1, "result": self.estimate}


class OfflineTestCase(unittest.TestCase):
    """Fails any test that reaches the network instead of its injected transport."""

    def setUp(self):
        guard = patch_open(side_effect=AssertionError("network access attempted"))
        guard.start()
        self.addCleanup(guard.stop)


class BuildUserOperationTest(OfflineTestCase):
    COMMON = {
        "sender",
        "nonce",
        "callData",
        "callGasLimit",
        "verificationGasLimit",
        "preVerificationGas",
        "maxFeePerGas",
        "maxPriorityFeePerGas",
        "signature",
    }

    def test_v07_shape_of_every_profile_and_phase(self):
        for profile in pb.PROFILES:
            birth = pb.build_user_operation(profile, "birth")
            post_birth = pb.build_user_operation(profile, "post_birth")
            with self.subTest(profile=profile):
                self.assertEqual(set(birth), self.COMMON | {"factory", "factoryData"})
                self.assertEqual(set(post_birth), self.COMMON)
                self.assertEqual(len(birth["factory"]), 42)
                self.assertEqual(birth["sender"], post_birth["sender"])
                self.assertGreater(int(birth["verificationGasLimit"], 16), int(post_birth["verificationGasLimit"], 16))
                for value in (*birth.values(), *post_birth.values()):
                    self.assertTrue(value.startswith("0x") and set(value[2:]) <= HEX, value)
                self.assertEqual(birth, pb.build_user_operation(profile, "birth"))

    def test_profiles_are_distinct_and_signatures_have_the_scheme_length(self):
        operations = {name: pb.build_user_operation(name, "birth") for name in pb.PROFILES}
        self.assertEqual(set(operations), {"p256_precompile_0x100", "p256_software_fallback", "secp256k1_raw"})
        self.assertEqual(len({op["sender"] for op in operations.values()}), 3)
        self.assertEqual(len({op["factoryData"] for op in operations.values()}), 3)
        lengths = {name: (len(op["signature"]) - 2) // 2 for name, op in operations.items()}
        self.assertEqual(lengths, {"p256_precompile_0x100": 64, "p256_software_fallback": 64, "secp256k1_raw": 65})

    def test_unknown_profile_or_phase_is_rejected(self):
        self.assertRaises(ValueError, pb.build_user_operation, "ed25519", "birth")
        self.assertRaises(ValueError, pb.build_user_operation, "secp256k1_raw", "rebirth")

    def test_dry_run_payloads_accepts_a_single_profile_name(self):
        payloads = pb.dry_run_payloads("secp256k1_raw")
        self.assertEqual(len(payloads), 2)
        phases = [(payload["profile"], payload["phase"]) for payload in payloads]
        self.assertEqual(phases, [("secp256k1_raw", "birth"), ("secp256k1_raw", "post_birth")])
        self.assertEqual(payloads, pb.dry_run_payloads(["secp256k1_raw"]))


class ClassifyBundlerErrorTest(OfflineTestCase):
    CASES = (
        (None, pb.ACCEPTED, None),
        ({"code": -32502, "message": f"banned precompile: {PRECOMPILE_ADDRESS}"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32500, "message": "rejected", "data": "RIP-7212 unavailable"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32500, "message": "P256VERIFY is not allowed"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32500, "message": "EIP-7951 unsupported"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32502, "message": "ERC-7562 violation: precompile call is forbidden"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32502, "message": "banned call to 0x100"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32502, "message": "P-256 verification is not allowed"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32500, "message": "precompile 0x100 is not available"}, pb.PRECOMPILE_REJECTED, None),
        ({"code": -32500, "message": "AA23 reverted", "data": {"to": "0x100"}}, pb.PRECOMPILE_REJECTED, "AA23"),
        ({"code": -32500, "message": f"AA23 {PRECOMPILE_ADDRESS} out of gas"}, pb.PRECOMPILE_REJECTED, "AA23"),
        ({"code": -32500, "message": "AA26 over verificationGasLimit"}, pb.GAS_EXCEEDED, "AA26"),
        ({"code": -32500, "message": "AA41 too little verificationGas"}, pb.GAS_EXCEEDED, "AA41"),
        ({"code": -32602, "message": "verificationGasLimit is above maxVerificationGas"}, pb.GAS_EXCEEDED, None),
        ({"code": -32602, "message": "verificationGasLimit too high"}, pb.GAS_EXCEEDED, None),
        ({"code": -32602, "message": "verificationGasLimit exceeds maximum"}, pb.GAS_EXCEEDED, None),
        ({"code": -32602, "message": "verification_gas_limit exceeded"}, pb.GAS_EXCEEDED, None),
        ({"code": -32500, "message": "verification gas limit exceeded"}, pb.GAS_EXCEEDED, None),
        ({"code": -32500, "message": "out of gas"}, pb.GAS_EXCEEDED, None),
        ({"code": -32521, "message": "execution reverted: out of gas"}, pb.RPC_OR_TRANSPORT, None),
        ({"code": -32500, "message": "AA23 reverted", "data": {"reason": "0x"}}, pb.AA_VALIDATION, "AA23"),
        ({"code": -32500, "message": "AA20 account not deployed"}, pb.AA_VALIDATION, "AA20"),
        ({"code": -32500, "message": "AA21 didn't pay prefund 0x1000"}, pb.AA_VALIDATION, "AA21"),
        ({"code": -32500, "message": "AA21 didn't pay prefund 0x100"}, pb.AA_VALIDATION, "AA21"),
        ({"code": -32502, "message": f"banned precompile: {OTHER_PRECOMPILE}"}, pb.RPC_OR_TRANSPORT, None),
        ({"code": -32502, "message": "account uses banned opcode: SELFBALANCE"}, pb.RPC_OR_TRANSPORT, None),
        ({"code": -32602, "message": "preVerificationGas too low"}, pb.RPC_OR_TRANSPORT, None),
        ({"code": -32602, "message": "pre-verification gas too low"}, pb.RPC_OR_TRANSPORT, None),
        ({"code": -32602, "message": "paymasterVerificationGasLimit too low"}, pb.RPC_OR_TRANSPORT, None),
        ({"code": -32601, "message": "Method not found"}, pb.RPC_OR_TRANSPORT, None),
        ("upstream timeout", pb.RPC_OR_TRANSPORT, None),
    )

    def test_categories_and_aa_codes(self):
        for error, category, aa_code in self.CASES:
            with self.subTest(error=error):
                outcome = pb.classify_bundler_error(error)
                self.assertEqual((outcome.category, outcome.aa_code), (category, aa_code))
                self.assertEqual(outcome, pb.classify_bundler_error(error))

    def test_error_code_is_kept_and_message_is_bounded(self):
        outcome = pb.classify_bundler_error({"code": -32601, "message": "x" * 1000})
        self.assertEqual((outcome.error_code, len(outcome.message)), (-32601, pb.MESSAGE_LIMIT))

    def test_accepted_needs_a_numeric_verification_gas_limit(self):
        accepted = pb.classify_estimate_response({"result": OK_ESTIMATE})
        self.assertEqual((accepted.category, accepted.verification_gas_limit), (pb.ACCEPTED, 200_000))
        decimal = pb.classify_estimate_response({"result": {"verificationGasLimit": 21000}})
        self.assertEqual((decimal.category, decimal.verification_gas_limit), (pb.ACCEPTED, 21000))
        for response in ({"result": {}}, {"result": {"verificationGasLimit": "0xzz"}}, {"result": None}, [], None):
            with self.subTest(response=response):
                self.assertEqual(pb.classify_estimate_response(response).category, pb.RPC_OR_TRANSPORT)


class RedactionTest(OfflineTestCase):
    CASES = (
        (f"cannot reach {SECRET_URL}", "cannot reach <redacted-url>"),
        (f"cannot reach {SECRET_URL.upper()}", "cannot reach <redacted-url>"),
        ("no route to bundler.invalid", "no route to <redacted-host>"),
        ("no route to BUNDLER.INVALID:443", "no route to <redacted-host>:443"),
        ("POST /v2/secret_token_12345 failed", "POST /v2/<redacted> failed"),
        ("rejected apikey=secret123", "rejected <redacted-query>"),
        ("key secret123 is unknown", "key <redacted> is unknown"),
        ("already <redacted-host> and <redacted-url>", "already <redacted-host> and <redacted-url>"),
        ("AA23 reverted", "AA23 reverted"),
        ("", ""),
    )

    def assert_no_secret(self, message):
        for fragment in SECRET_FRAGMENTS:
            self.assertNotIn(fragment, message)

    def test_url_and_its_secret_parts_are_scrubbed(self):
        for text, expected in self.CASES:
            with self.subTest(text=text):
                redacted = pb._redact_rpc_url(text, SECRET_URL)
                self.assertEqual(redacted, expected)
                self.assertEqual(pb._redact_rpc_url(redacted, SECRET_URL), expected)

    def test_trailing_slash_credentials_and_empty_url(self):
        self.assertEqual(pb._redact_rpc_url(f"{RPC_URL} is down", RPC_URL + "/"), "<redacted-url> is down")
        keyed = "https://alice:hunter2pw@bundler.invalid:8443/rpc"
        redacted = pb._redact_rpc_url("401 for alice / hunter2pw at bundler.invalid:8443", keyed)
        self.assertEqual(redacted, "401 for <redacted> / <redacted> at <redacted-host>:8443")
        self.assertEqual(pb._redact_rpc_url(f"401 for {keyed}", keyed), "401 for <redacted-url>")
        self.assertEqual(pb._redact_rpc_url(f"cannot reach {SECRET_URL}", ""), f"cannot reach {SECRET_URL}")

    def test_classifier_message_is_redacted_only_when_the_url_is_known(self):
        error = {"code": -32000, "message": "upstream failed", "data": {"url": SECRET_URL}}
        self.assertIn(SECRET_URL, pb.classify_bundler_error(error).message)
        outcome = pb.classify_bundler_error(error, rpc_url=SECRET_URL)
        self.assertEqual(outcome.message, 'upstream failed {"url": "<redacted-url>"}')
        self.assertEqual(pb.classify_estimate_response({"error": error}, rpc_url=SECRET_URL), outcome)

    def test_entrypoint_error_and_outcome_messages_are_redacted(self):
        def unreachable(method, params):
            raise pb.TransportError(f"cannot connect to bundler.invalid:443 ({SECRET_URL})")

        def rejecting(method, params):
            if method == pb.ENTRYPOINTS_METHOD:
                return {"result": [pb.ENTRYPOINT_V07]}
            return {"error": {"code": -32500, "message": f"AA23 reverted, see {SECRET_URL}"}}

        def refusing(method, params):
            return {"error": {"code": -32000, "message": f"upstream {SECRET_URL} unavailable"}}

        report = pb.probe_bundler(SECRET_URL, ["secp256k1_raw"], transport=unreachable)
        expected = "transport failure: cannot connect to <redacted-host>:443 (<redacted-url>)"
        self.assertEqual((report.entrypoint_supported, report.entrypoint_error), (False, expected))
        refused = pb.probe_bundler(SECRET_URL, ["secp256k1_raw"], transport=refusing)
        self.assertEqual(refused.entrypoint_error, "upstream <redacted-url> unavailable")
        results = pb.probe_bundler(SECRET_URL, ["secp256k1_raw"], transport=rejecting).results
        self.assertEqual([result.outcome.category for result in results], [pb.AA_VALIDATION] * 2)
        self.assertEqual({result.outcome.message for result in results}, {"AA23 reverted, see <redacted-url>"})
        documents = [asdict(report), asdict(refused), *(asdict(result) for result in results)]
        self.assert_no_secret(json.dumps(documents))

    def test_redaction_precedes_truncation_at_the_message_limit(self):
        # Truncating first would cut the URL in half and leave an unrecognizable, unredacted prefix.
        for offset in range(pb.MESSAGE_LIMIT - len(SECRET_URL) - 25, pb.MESSAGE_LIMIT + 5):
            leak = "e" * offset + " " + SECRET_URL

            def unreachable(method, params, leak=leak):
                raise pb.TransportError(leak)

            def rejecting(method, params, leak=leak):
                if method == pb.ENTRYPOINTS_METHOD:
                    return {"result": [pb.ENTRYPOINT_V07]}
                return {"error": {"code": -32000, "message": leak}}

            messages = [pb.probe_bundler(SECRET_URL, ["secp256k1_raw"], transport=unreachable).entrypoint_error]
            results = pb.probe_bundler(SECRET_URL, ["secp256k1_raw"], transport=rejecting).results
            messages += [result.outcome.message for result in results]
            messages.append(pb.classify_bundler_error({"code": -32000, "message": leak}, rpc_url=SECRET_URL).message)
            with self.subTest(offset=offset):
                self.assertEqual(len(messages), 4)
                for message in messages:
                    self.assertTrue(message)
                    self.assertLessEqual(len(message), pb.MESSAGE_LIMIT)
                    self.assert_no_secret(message)


class HttpTransportTest(OfflineTestCase):
    def call(self, url=RPC_URL):
        return pb.http_transport(url)(pb.ENTRYPOINTS_METHOD, [])

    def assert_transport_error(self, fragment, **open_kwargs):
        with patch_open(**open_kwargs), self.assertRaises(pb.TransportError) as raised:
            self.call()
        self.assertIn(fragment, str(raised.exception))

    def test_http_error_with_a_json_rpc_error_body_is_returned_and_closed(self):
        payload = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32500, "message": "AA23 reverted"}}
        error, stream = http_error(500, json.dumps(payload).encode())
        with patch_open(side_effect=error):
            self.assertEqual(self.call(), payload)
        self.assertTrue(stream.closed)
        self.assertEqual(pb.classify_estimate_response(payload).category, pb.AA_VALIDATION)

    def test_http_error_without_a_json_rpc_error_keeps_its_status_and_is_closed(self):
        bodies = {
            502: b"",
            503: b"<html><body>Service Unavailable</body></html>",
            401: b'{"message": "unauthorized"}',
            429: b'["rate limited"]',
            500: b" " * (pb.MAX_RESPONSE_BYTES + 2),
        }
        for status, body in bodies.items():
            error, stream = http_error(status, body)
            with self.subTest(status=status):
                self.assert_transport_error(f"HTTP {status}", side_effect=error)
                self.assertTrue(stream.closed)

    def test_http_error_status_reaches_the_report(self):
        error, stream = http_error(502, b"<html>Bad Gateway</html>")
        with patch_open(side_effect=error):
            report = pb.probe_bundler(RPC_URL, ["secp256k1_raw"])
        self.assertFalse(report.entrypoint_supported)
        self.assertEqual(report.entrypoint_error, "transport failure: HTTP 502")
        self.assertTrue(stream.closed)

    def test_successful_body_that_is_not_a_json_object_is_rejected(self):
        self.assert_transport_error("not JSON", return_value=http_response(b"<html>ok</html>"))
        self.assert_transport_error("not JSON", return_value=http_response(b""))
        self.assert_transport_error("not JSON", return_value=http_response(b"\xff\xfe{}"))
        for body in (b"[1, 2]", b'"ok"', b"7", b"null"):
            with self.subTest(body=body):
                self.assert_transport_error("not a JSON-RPC object", return_value=http_response(body))

    def test_response_body_is_capped(self):
        payload = {"result": [pb.ENTRYPOINT_V07]}
        encoded = json.dumps(payload).encode()
        at_limit = http_response(encoded + b" " * (pb.MAX_RESPONSE_BYTES - len(encoded)))
        with patch_open(return_value=at_limit):
            self.assertEqual(self.call(), payload)
        at_limit.__enter__.return_value.read.assert_called_once_with(pb.MAX_RESPONSE_BYTES + 1)
        oversized = http_response(encoded + b" " * (pb.MAX_RESPONSE_BYTES - len(encoded) + 1))
        self.assert_transport_error("exceeds", return_value=oversized)
        self.assertEqual(pb.MAX_RESPONSE_BYTES, 1_048_576)

    def test_redirect_statuses_are_rejected_and_closed(self):
        for status in (301, 302, 303, 307, 308):
            error, stream = http_error(status, b'{"error": {"code": -32000, "message": "moved"}}')
            with self.subTest(status=status):
                self.assert_transport_error(f"HTTP {status}: redirect rejected", side_effect=error)
                self.assertTrue(stream.closed)

    def test_redirect_handler_refuses_to_build_the_follow_up_request(self):
        request = urllib.request.Request(RPC_URL, data=b"{}")
        with self.assertRaises(urllib.error.HTTPError) as raised:
            pb._NoRedirectHandler().redirect_request(request, io.BytesIO(), 307, "Temporary", Message(), "http://x/")
        self.assertEqual(raised.exception.code, 307)
        raised.exception.close()

    def test_redirect_is_rejected_by_the_real_opener_without_a_second_request(self):
        opened = []

        def redirecting(handler, request):
            opened.append(request.full_url)
            headers = Message()
            headers["Location"] = "http://169.254.169.254/latest/meta-data"
            response = urllib.response.addinfourl(io.BytesIO(b""), headers, request.full_url, 302)
            response.msg = "Found"
            return response

        no_proxies = mock.patch.object(urllib.request, "getproxies", return_value={})
        fake_wire = mock.patch.object(urllib.request.HTTPHandler, "http_open", redirecting)
        with patch_open(new=REAL_OPEN), no_proxies, fake_wire, self.assertRaises(pb.TransportError) as raised:
            self.call("http://bundler.invalid/rpc")
        self.assertEqual(str(raised.exception), "HTTP 302: redirect rejected")
        self.assertEqual(opened, ["http://bundler.invalid/rpc"])

    def test_http_client_failures_are_transport_errors(self):
        self.assert_transport_error("BadStatusLine", side_effect=http.client.BadStatusLine("garbage"))
        truncated = mock.MagicMock()
        truncated.__enter__.return_value.read.side_effect = http.client.IncompleteRead(b"partial", 10)
        self.assert_transport_error("IncompleteRead", return_value=truncated)
        self.assert_transport_error("TimeoutError", side_effect=TimeoutError("timed out"))
        self.assert_transport_error("ConnectionResetError", side_effect=ConnectionResetError(54, "reset"))
        with patch_open(side_effect=http.client.BadStatusLine("garbage")):
            report = pb.probe_bundler(RPC_URL, ["secp256k1_raw"])
        self.assertEqual(report.entrypoint_error, "transport failure: BadStatusLine")

        def broken(method, params):
            raise http.client.IncompleteRead(b"", 5)

        broken_report = pb.probe_bundler("unused", ["secp256k1_raw"], transport=broken)
        self.assertTrue(broken_report.entrypoint_error.startswith("transport failure: "))

    def test_transport_error_text_is_free_of_the_url(self):
        reason = f"cannot connect to bundler.invalid:443 ({SECRET_URL})"
        with patch_open(side_effect=urllib.error.URLError(reason)), self.assertRaises(pb.TransportError) as raised:
            self.call(SECRET_URL)
        self.assertEqual(str(raised.exception), "cannot connect to <redacted-host>:443 (<redacted-url>)")
        with patch_open(side_effect=urllib.error.URLError(reason)):
            report = pb.probe_bundler(SECRET_URL, ["secp256k1_raw"])
        expected = "transport failure: cannot connect to <redacted-host>:443 (<redacted-url>)"
        self.assertEqual(report.entrypoint_error, expected)

    def test_invalid_urls_are_rejected_without_being_echoed(self):
        invalid = (
            "https://",
            "https://host:badport",
            "https://bundler.invalid:99999/rpc",
            "https://:8443/rpc",
            "https://[::1",
            "https://bundler.invalid/rpc path",
            " https://bundler.invalid/rpc",
            "https://bundler.invalid/\trpc",
            "https://bundler.invalid/rpc\r\nX-Injected: 1",
            "\x00https://bundler.invalid/rpc",
            "bundler.invalid/rpc",
            "ftp://bundler.invalid",
            "file:///etc/hosts",
            "",
        )
        for url in invalid:
            with self.subTest(url=url), self.assertRaises(ValueError) as raised:
                pb.http_transport(url)
            for fragment in ("badport", "bundler", "X-Injected", "99999", "etc/hosts"):
                self.assertNotIn(fragment, str(raised.exception))
        valid = ("http://localhost:4337", "HTTPS://Bundler.invalid:8443/rpc?apikey=placeholder", "https://[::1]/rpc")
        for url in valid:
            with self.subTest(url=url):
                self.assertTrue(callable(pb.http_transport(url)))


class ProbeBundlerTest(OfflineTestCase):
    def test_all_profiles_accepted(self):
        bundler = FakeBundler(entrypoints=["0x" + "5f" * 20, pb.ENTRYPOINT_V07.lower()])
        report = pb.probe_bundler("unused", pb.PROFILES, transport=bundler)
        self.assertTrue(report.entrypoint_supported)
        self.assertEqual(bundler.calls[0], (pb.ENTRYPOINTS_METHOD, []))
        expected = [(name, phase) for name in pb.PROFILES for phase in pb.PHASES]
        self.assertEqual([(result.profile, result.phase) for result in report.results], expected)
        for (method, params), (name, phase) in zip(bundler.calls[1:], expected, strict=True):
            self.assertEqual(method, pb.ESTIMATE_METHOD)
            self.assertEqual(params, [pb.build_user_operation(name, phase), pb.ENTRYPOINT_V07])
        self.assertEqual({result.outcome.category for result in report.results}, {pb.ACCEPTED})
        self.assertEqual({result.outcome.verification_gas_limit for result in report.results}, {200_000})
        json.dumps(asdict(report))

    def test_mixed_outcomes_are_reported_per_profile_and_phase(self):
        errors = {
            ("p256_precompile_0x100", "birth"): {"code": -32502, "message": f"banned precompile {PRECOMPILE_ADDRESS}"},
            ("p256_software_fallback", "post_birth"): {"code": -32500, "message": "AA26 over verificationGasLimit"},
            ("secp256k1_raw", "birth"): {"code": -32500, "message": "AA13 initCode failed or OOG"},
        }
        report = pb.probe_bundler("unused", pb.PROFILES, transport=FakeBundler(errors=errors))
        categories = {(result.profile, result.phase): result.outcome.category for result in report.results}
        self.assertEqual(categories[("p256_precompile_0x100", "birth")], pb.PRECOMPILE_REJECTED)
        self.assertEqual(categories[("p256_software_fallback", "post_birth")], pb.GAS_EXCEEDED)
        self.assertEqual(categories[("secp256k1_raw", "birth")], pb.AA_VALIDATION)
        self.assertEqual(sorted(categories.values()).count(pb.ACCEPTED), 3)

    def test_unsupported_entrypoint_stops_before_any_estimation(self):
        bundler = FakeBundler(entrypoints=["0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789"])
        report = pb.probe_bundler("unused", pb.PROFILES, transport=bundler)
        self.assertFalse(report.entrypoint_supported)
        self.assertTrue(report.entrypoint_error)
        self.assertEqual((report.results, len(bundler.calls)), ([], 1))

    def test_entrypoint_json_rpc_error_with_an_empty_message_keeps_its_code(self):
        cases = (
            ({"code": -32601, "message": ""}, "JSON-RPC error -32601"),
            ({"code": -32601}, "JSON-RPC error -32601"),
            ({"message": ""}, "JSON-RPC error"),
            ({"code": -32601, "message": "Method not found"}, "Method not found"),
        )
        for error, expected in cases:

            def failing(method, params, error=error):
                return {"error": error}

            with self.subTest(error=error):
                report = pb.probe_bundler("unused", ["secp256k1_raw"], transport=failing)
                self.assertEqual((report.entrypoint_supported, report.entrypoint_error), (False, expected))

    def test_transport_failures_are_classified_not_raised(self):
        def refuse(method, params):
            raise OSError("connection refused")

        def flaky(method, params):
            if method == pb.ESTIMATE_METHOD:
                raise pb.TransportError("HTTP 502")
            return {"result": [pb.ENTRYPOINT_V07]}

        refused = pb.probe_bundler("unused", ["secp256k1_raw"], transport=refuse)
        self.assertEqual((refused.entrypoint_supported, refused.results), (False, []))
        self.assertIn("connection refused", refused.entrypoint_error)
        results = pb.probe_bundler("unused", "secp256k1_raw", transport=flaky).results
        self.assertEqual([result.outcome.category for result in results], [pb.RPC_OR_TRANSPORT] * 2)

    def test_unknown_profile_is_rejected_before_any_call(self):
        bundler = FakeBundler()
        self.assertRaises(ValueError, pb.probe_bundler, "unused", ["ed25519"], transport=bundler)
        self.assertEqual(bundler.calls, [])

    def test_default_transport_posts_json_rpc_and_keeps_the_url_out_of_the_report(self):
        url = "https://bundler.invalid/rpc?apikey=placeholder"
        payload = {"result": [pb.ENTRYPOINT_V07]}
        with patch_open(return_value=http_response(json.dumps(payload).encode())) as opened:
            self.assertEqual(pb.http_transport(url)(pb.ENTRYPOINTS_METHOD, []), payload)
        request = opened.call_args.args[0]
        self.assertEqual(request.full_url, url)
        self.assertEqual(opened.call_args.kwargs, {"timeout": pb.HTTP_TIMEOUT_SECONDS})
        body = {"jsonrpc": "2.0", "id": 1, "method": pb.ENTRYPOINTS_METHOD, "params": []}
        self.assertEqual(json.loads(request.data), body)
        with patch_open(side_effect=urllib.error.URLError("refused")):
            report = pb.probe_bundler(url, pb.PROFILES)
        self.assertEqual((report.entrypoint_supported, report.entrypoint_error), (False, "transport failure: refused"))
        self.assertNotIn("bundler.invalid", json.dumps(asdict(report)))
        self.assertRaises(ValueError, pb.http_transport, "file:///etc/hosts")

    def test_custom_operations_are_sent_unchanged_and_classified(self):
        bundler = ScriptedBundler({"result": OK_ESTIMATE}, {"error": AA24_ERROR})
        custom = [("p256_signed", "post_birth", SIGNED_OPERATION), ("p256_signed", "birth", SIGNED_BIRTH_OPERATION)]
        # The profiles are not read when custom operations are given: an unknown name is not even looked up.
        report = pb.probe_bundler("unused", ["ed25519"], transport=bundler, custom_operations=custom)
        self.assertTrue(report.entrypoint_supported)
        self.assertEqual(bundler.calls[0], (pb.ENTRYPOINTS_METHOD, []))
        expected = [[SIGNED_OPERATION, pb.ENTRYPOINT_V07], [SIGNED_BIRTH_OPERATION, pb.ENTRYPOINT_V07]]
        self.assertEqual(bundler.estimated(), expected)
        self.assertEqual(len(bundler.calls), 3)
        outcomes = [(result.profile, result.phase, result.outcome.category) for result in report.results]
        expected = [("p256_signed", "post_birth", pb.ACCEPTED), ("p256_signed", "birth", pb.AA_VALIDATION)]
        self.assertEqual(outcomes, expected)
        accepted, rejected = (result.outcome for result in report.results)
        self.assertEqual(accepted.verification_gas_limit, 200_000)
        self.assertEqual((rejected.aa_code, rejected.error_code), ("AA24", -32500))
        json.dumps(asdict(report))

    def test_custom_operations_loaded_from_a_file_reach_the_bundler(self):
        path = write_operations(self, [operation_entry("p256_signed", "post_birth", SIGNED_OPERATION)])
        error = {"code": -32502, "message": f"banned precompile: {PRECOMPILE_ADDRESS}"}
        bundler = ScriptedBundler({"error": error})
        loaded = pb.load_custom_operations(path)
        report = pb.probe_bundler("unused", pb.PROFILES, transport=bundler, custom_operations=loaded)
        self.assertEqual(bundler.estimated(), [[SIGNED_OPERATION, pb.ENTRYPOINT_V07]])
        self.assertEqual([result.outcome.category for result in report.results], [pb.PRECOMPILE_REJECTED])
        payload = {"profile": "p256_signed", "phase": "post_birth", "method": pb.ESTIMATE_METHOD}
        payload["params"] = [SIGNED_OPERATION, pb.ENTRYPOINT_V07]
        self.assertEqual(pb.dry_run_payloads(pb.PROFILES, custom_operations=loaded), [payload])

    def test_malformed_custom_operations_are_rejected_before_any_call(self):
        malformed = (
            [],
            (),
            "p256_signed",
            {"p256_signed": SIGNED_OPERATION},
            [SIGNED_OPERATION],
            [("p256_signed", "post_birth")],
            [("p256_signed", "post_birth", SIGNED_OPERATION, "extra")],
            [("", "post_birth", SIGNED_OPERATION)],
            [(7, "post_birth", SIGNED_OPERATION)],
            [("p256_signed", None, SIGNED_OPERATION)],
            [("p256_signed", "post_birth", {})],
            [("p256_signed", "post_birth", "0x")],
        )
        for custom in malformed:
            bundler = ScriptedBundler()
            with self.subTest(custom=custom), self.assertRaises(ValueError):
                pb.probe_bundler("unused", pb.PROFILES, transport=bundler, custom_operations=custom)
            self.assertEqual(bundler.calls, [])


class LoadCustomOperationsTest(OfflineTestCase):
    ENTRIES = [
        operation_entry("p256_signed", "post_birth", SIGNED_OPERATION),
        operation_entry("p256_signed", "birth", SIGNED_BIRTH_OPERATION),
    ]
    EXPECTED = [("p256_signed", "post_birth", SIGNED_OPERATION), ("p256_signed", "birth", SIGNED_BIRTH_OPERATION)]

    def assert_rejected(self, content, fragment=""):
        with self.assertRaises(ValueError) as raised:
            pb.load_custom_operations(write_operations(self, content))
        message = str(raised.exception)
        self.assertIn(fragment, message)
        # The message never echoes the content of the file.
        for secret in (SIGNED_OPERATION["signature"], SIGNED_OPERATION["sender"]):
            self.assertNotIn(secret, message)

    def test_top_level_list_and_operations_object_are_both_accepted(self):
        for document in (self.ENTRIES, {"operations": self.ENTRIES}):
            with self.subTest(top_level=type(document).__name__):
                loaded = pb.load_custom_operations(write_operations(self, document))
                self.assertEqual(loaded, self.EXPECTED)
                for (profile, phase, operation), entry in zip(loaded, self.ENTRIES, strict=True):
                    self.assertEqual((profile, phase), (entry["profile"], entry["phase"]))
                    self.assertEqual(operation, entry["operation"])

    def test_any_phase_label_and_any_operation_field_are_kept(self):
        operation = SIGNED_OPERATION | {"paymaster": "0x" + "9a" * 20, "eip7702Auth": {"chainId": "0x1"}}
        loaded = pb.load_custom_operations(write_operations(self, [operation_entry("custom", "steady", operation)]))
        self.assertEqual(loaded, [("custom", "steady", operation)])

    def test_malformed_json_is_rejected(self):
        for text in ("", "{not json", "[" + json.dumps(self.ENTRIES[0]), json.dumps(self.ENTRIES)[:-1] + ",]"):
            with self.subTest(text=text[:16]):
                self.assert_rejected(text, "not JSON")

    def test_unreadable_file_is_rejected(self):
        missing = write_operations(self, self.ENTRIES).with_name("absent.json")
        with self.assertRaises(ValueError) as raised:
            pb.load_custom_operations(missing)
        self.assertIn("cannot be read", str(raised.exception))
        self.assertNotIn(str(missing.parent), str(raised.exception))

    def test_wrong_top_level_shape_is_rejected(self):
        documents = (
            [],
            {},
            {"operations": []},
            {"operations": self.ENTRIES[0]},
            {"operations": None},
            {"ops": self.ENTRIES},
            {"operations": self.ENTRIES, "extra": 1},
            self.ENTRIES[0],
            "p256_signed",
            7,
            None,
        )
        for document in documents:
            # Encoded here: the helper writes a string as raw text, and a JSON string is one of the cases.
            with self.subTest(document=json.dumps(document)[:40]):
                self.assert_rejected(json.dumps(document), "the operations file must")

    def test_entry_with_a_missing_or_extra_key_is_rejected(self):
        entry = self.ENTRIES[0]
        for missing in ("profile", "phase", "operation"):
            partial = {key: value for key, value in entry.items() if key != missing}
            with self.subTest(missing=missing):
                self.assert_rejected([partial], "operations[0]")
                self.assert_rejected({"operations": [entry, partial]}, "operations[1]")
        for document in ([entry | {"extra": 1}], [SIGNED_OPERATION], ["p256_signed"], [[entry]], [None]):
            with self.subTest(document=json.dumps(document)[:40]):
                self.assert_rejected(document, "operations[0]")

    def test_entry_with_a_wrong_type_is_rejected(self):
        cases = (
            ("profile", 7),
            ("profile", None),
            ("profile", ""),
            ("profile", ["p256_signed"]),
            ("phase", 1),
            ("phase", None),
            ("phase", ["birth"]),
            ("operation", {}),
            ("operation", []),
            ("operation", [SIGNED_OPERATION]),
            ("operation", "0x"),
            ("operation", None),
        )
        for key, value in cases:
            with self.subTest(key=key, value=value):
                self.assert_rejected([self.ENTRIES[0] | {key: value}], f'operations[0]: "{key}"')


class CliTest(OfflineTestCase):
    def run_cli(self, *argv):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(io.StringIO()):
            status = pb.main(list(argv))
        return status, stdout.getvalue()

    def test_dry_run_prints_the_exact_payloads_without_network(self):
        status, output = self.run_cli("--dry-run")
        payloads = json.loads(output)
        self.assertEqual((status, len(payloads)), (0, 6))
        for payload in payloads:
            operation = pb.build_user_operation(payload["profile"], payload["phase"])
            self.assertEqual(payload["method"], pb.ESTIMATE_METHOD)
            self.assertEqual(payload["params"], [operation, pb.ENTRYPOINT_V07])

    def test_probe_report_is_printed_and_written_to_json_out(self):
        fake = mock.patch.object(pb, "http_transport", return_value=FakeBundler())
        with tempfile.TemporaryDirectory() as directory, fake:
            target = Path(directory) / "report.json"
            status, output = self.run_cli("--rpc-url", "https://bundler.invalid/rpc", "--json-out", str(target))
            written = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual((status, written), (0, json.loads(output)))
        self.assertEqual((written["entrypoint"], len(written["results"])), (pb.ENTRYPOINT_V07, 6))

    def test_exit_status_is_1_when_entrypoint_v07_is_not_served(self):
        with mock.patch.object(pb, "http_transport", return_value=FakeBundler(entrypoints=[])):
            self.assertEqual(self.run_cli("--rpc-url", "https://bundler.invalid/rpc")[0], 1)

    def test_usage_errors_exit_with_status_2(self):
        for argv in ([], ["--rpc-url", "ftp://bundler.invalid"], ["--rpc-url", "https://host:badport"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit) as raised:
                self.run_cli(*argv)
            self.assertEqual(raised.exception.code, 2)

    def test_ops_json_sends_the_signed_operations_and_classifies_the_answers(self):
        error = {"code": -32502, "message": f"banned precompile: {PRECOMPILE_ADDRESS}"}
        entries = [
            operation_entry("p256_signed", "post_birth", SIGNED_OPERATION),
            operation_entry("p256_signed", "birth", SIGNED_BIRTH_OPERATION),
        ]
        for document in (entries, {"operations": entries}):
            bundler = ScriptedBundler({"result": OK_ESTIMATE}, {"error": error})
            path = write_operations(self, document)
            fake = mock.patch.object(pb, "http_transport", return_value=bundler)
            with self.subTest(top_level=type(document).__name__), fake as built:
                status, output = self.run_cli("--rpc-url", RPC_URL, "--ops-json", str(path))
                report = json.loads(output)
                built.assert_called_once_with(RPC_URL)
                self.assertEqual((status, report["entrypoint_supported"]), (0, True))
                expected = [[SIGNED_OPERATION, pb.ENTRYPOINT_V07], [SIGNED_BIRTH_OPERATION, pb.ENTRYPOINT_V07]]
                self.assertEqual(bundler.estimated(), expected)
                self.assertEqual(len(bundler.calls), 3)
                labels = [(result["profile"], result["phase"]) for result in report["results"]]
                self.assertEqual(labels, [("p256_signed", "post_birth"), ("p256_signed", "birth")])
                accepted, rejected = (result["outcome"] for result in report["results"])
                self.assertEqual(accepted["category"], pb.ACCEPTED)
                self.assertEqual(accepted["verification_gas_limit"], 200_000)
                self.assertEqual(rejected["category"], pb.PRECOMPILE_REJECTED)
                self.assertEqual(rejected["error_code"], -32502)

    def test_ops_json_dry_run_prints_the_custom_payloads_without_network(self):
        path = write_operations(self, [operation_entry("p256_signed", "post_birth", SIGNED_OPERATION)])
        status, output = self.run_cli("--dry-run", "--ops-json", str(path))
        payload = {"profile": "p256_signed", "phase": "post_birth", "method": pb.ESTIMATE_METHOD}
        payload["params"] = [SIGNED_OPERATION, pb.ENTRYPOINT_V07]
        self.assertEqual((status, json.loads(output)), (0, [payload]))

    def test_invalid_ops_json_exits_with_status_2_before_any_call(self):
        for content in ("{not json", [], [{"profile": "p256_signed", "phase": "birth"}]):
            path = write_operations(self, content)
            with self.subTest(content=content), mock.patch.object(pb, "http_transport") as built:
                with self.assertRaises(SystemExit) as raised:
                    self.run_cli("--rpc-url", RPC_URL, "--ops-json", str(path))
                self.assertEqual(raised.exception.code, 2)
                built.assert_not_called()

    def test_empty_ops_json_path_exits_with_status_2_instead_of_the_placeholder_profiles(self):
        for argv in (["--dry-run", "--ops-json", ""], ["--rpc-url", RPC_URL, "--ops-json", ""]):
            stdout, stderr = io.StringIO(), io.StringIO()
            with self.subTest(argv=argv), mock.patch.object(pb, "http_transport") as built:
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as raised:
                        pb.main(argv)
                self.assertEqual(raised.exception.code, 2)
                self.assertIn("--ops-json", stderr.getvalue())
                self.assertEqual(stdout.getvalue(), "")
                built.assert_not_called()
        for path in ("", "   ", Path("")):
            with self.subTest(path=path), self.assertRaises(ValueError):
                pb.load_custom_operations(path)


if __name__ == "__main__":
    unittest.main()
