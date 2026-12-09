"""Tests of the validation and of the redaction of JSON-RPC endpoint URLs."""

import pytest

from scripts.tools import rpc_url

KEYED_URL = "https://alice:hunter2pw@rpc.invalid:8443/v2/k3y9f8e7?apikey=s3cr3t-value&chain=1#frag-token"
STRUCTURAL_URL = "https://rpc.invalid/rpc/v1/api?network=rpc&version=v2&chain=1&retry=7"
#: URLs refused whatever the caller allows: (URL, fragment of the error).
MALFORMED = [
    pytest.param("", "must start with https://", id="empty"),
    pytest.param("rpc.invalid/v1", "must start with https://", id="no-scheme"),
    pytest.param("ftp://rpc.invalid", "must start with https://", id="ftp"),
    pytest.param("file:///etc/hosts", "must start with https://", id="file"),
    pytest.param("ws://rpc.invalid", "must start with https://", id="websocket"),
    pytest.param("https://", "must name a host", id="no-host"),
    pytest.param("https://:8443/rpc", "must name a host", id="port-without-host"),
    pytest.param("https://rpc.invalid:badport", "invalid host or port", id="non-numeric-port"),
    pytest.param("https://rpc.invalid:99999/rpc", "invalid host or port", id="port-out-of-range"),
    pytest.param("https://[::1", "invalid host or port", id="unclosed-ipv6"),
    pytest.param("https://rpc.invalid/rpc path", "whitespace or control characters", id="space"),
    pytest.param(" https://rpc.invalid/rpc", "whitespace or control characters", id="leading-space"),
    pytest.param("https://rpc.invalid/\trpc", "whitespace or control characters", id="tab"),
    pytest.param("https://rpc.invalid/rpc\r\nX-Injected: 1", "whitespace or control characters", id="header-injection"),
    pytest.param("\x00https://rpc.invalid/rpc", "whitespace or control characters", id="nul"),
    pytest.param("https://rpc.invalid/\x7frpc", "whitespace or control characters", id="delete"),
]
SECURE = ["https://rpc.invalid", "HTTPS://Rpc.invalid:8443/rpc?apikey=placeholder", "https://[::1]/rpc"]
INSECURE = ["http://rpc.invalid/rpc", "http://localhost:8545", "http://127.0.0.1:8545", "http://[::1]:8545", "HTTP://x"]
#: Echoes of `KEYED_URL`: (message, redacted message).
ECHOES = [
    pytest.param(f"cannot reach {KEYED_URL}", "cannot reach <redacted>", id="whole-url"),
    pytest.param(f"cannot reach {KEYED_URL.upper()}", "cannot reach <redacted>", id="whole-url-upper-case"),
    pytest.param("no route to rpc.invalid", "no route to <redacted>", id="host"),
    pytest.param("no route to RPC.INVALID:8443", "no route to <redacted>:8443", id="host-upper-case-and-port"),
    pytest.param("401 for alice / hunter2pw", "401 for <redacted> / <redacted>", id="credentials"),
    pytest.param("denied alice:hunter2pw@rpc.invalid:8443", "denied <redacted>", id="network-location"),
    pytest.param("POST /v2/k3y9f8e7 failed", "POST /v2/<redacted> failed", id="path-key"),
    pytest.param("key s3cr3t-value is unknown", "key <redacted> is unknown", id="bare-query-value"),
    pytest.param("rejected apikey=s3cr3t-value", "rejected apikey=<redacted>", id="query-pair"),
    pytest.param("rejected apikey=rotated-elsewhere", "rejected apikey=<redacted>", id="query-pair-of-another-value"),
    pytest.param("query ?apikey=abc&chain=1&other=2", "query ?apikey=<redacted>&chain=<redacted>&other=2", id="pairs"),
    pytest.param("anchor frag-token rejected", "anchor <redacted> rejected", id="fragment"),
    pytest.param("see https://elsewhere.invalid/x?y=z now", "see <redacted> now", id="another-url"),
    pytest.param("see http://elsewhere.invalid", "see <redacted>", id="another-insecure-url"),
    pytest.param("already <redacted> and <redacted>", "already <redacted> and <redacted>", id="placeholders"),
    pytest.param("AA23 reverted", "AA23 reverted", id="nothing-to-redact"),
    pytest.param("", "", id="empty"),
]
#: Ordinary text that the benign tokens of `STRUCTURAL_URL` must not corrupt.
ORDINARY = [
    "JSON-RPC error code 1",
    "the rpc method failed with code 7 under v1 and V2",
    "api v2 returned 1 result",
    "retry 7 of 7",
]


@pytest.mark.parametrize("url", SECURE)
def test_an_https_url_is_valid_whatever_the_caller_allows(url: str) -> None:
    rpc_url.validate_rpc_url(url)
    rpc_url.validate_rpc_url(url, allow_insecure_http=True)


@pytest.mark.parametrize("url", INSECURE)
def test_plain_http_is_refused_unless_explicitly_allowed_even_on_loopback(url: str) -> None:
    with pytest.raises(ValueError, match="plain http:// has to be allowed explicitly"):
        rpc_url.validate_rpc_url(url)
    with pytest.raises(ValueError, match="plain http:// has to be allowed explicitly"):
        rpc_url.validate_rpc_url(url, allow_insecure_http=False)
    rpc_url.validate_rpc_url(url, allow_insecure_http=True)


@pytest.mark.parametrize(("url", "message"), MALFORMED)
@pytest.mark.parametrize("allow", [False, True])
def test_a_malformed_url_is_refused_without_being_echoed(url: str, message: str, allow: bool) -> None:
    with pytest.raises(ValueError) as caught:
        rpc_url.validate_rpc_url(url, allow_insecure_http=allow)
    assert message in str(caught.value)
    assert not any(part in str(caught.value) for part in ("rpc.invalid", "badport", "99999", "X-Injected", "etc/hosts"))


@pytest.mark.parametrize("url", [None, 7, b"https://rpc.invalid", ["https://rpc.invalid"]])
def test_a_url_that_is_not_a_string_is_refused(url: object) -> None:
    with pytest.raises(ValueError, match="whitespace or control characters"):
        rpc_url.validate_rpc_url(url)  # type: ignore[arg-type]


@pytest.mark.parametrize(("message", "expected"), ECHOES)
def test_redact_removes_every_echo_of_the_endpoint_and_is_idempotent(message: str, expected: str) -> None:
    redacted = rpc_url.redact(message, KEYED_URL)

    assert redacted == expected
    assert rpc_url.redact(redacted, KEYED_URL) == expected


@pytest.mark.parametrize("message", ORDINARY)
def test_structural_words_and_single_digits_are_never_redacted_on_their_own(message: str) -> None:
    assert rpc_url.redact(message, STRUCTURAL_URL) == message
    assert rpc_url.redact(message, "https://rpc.invalid/rpc") == message
    assert rpc_url.redact(message, "https://api:v1@rpc.invalid/1#rpc") == message


def test_a_benign_value_is_still_redacted_inside_its_key_value_pair() -> None:
    message = "bad parameters network=rpc version=v2 chain=1 retry=7 on JSON-RPC code 1"
    expected = (
        "bad parameters network=<redacted> version=<redacted> chain=<redacted> "
        "retry=<redacted> on JSON-RPC code 1"
    )

    assert rpc_url.redact(message, STRUCTURAL_URL) == expected
    assert rpc_url.redact(expected, STRUCTURAL_URL) == expected


def test_a_short_token_is_redacted_only_where_it_stands_alone() -> None:
    url = "https://d:ed@rpc.invalid/ab?k=xy"

    assert (
        rpc_url.redact("401 for d with ed on /ab (xy)", url)
        == "401 for <redacted> with <redacted> on /<redacted> (<redacted>)"
    )
    assert rpc_url.redact("denied, added, cabs and proxy", url) == "denied, added, cabs and proxy"
    assert rpc_url.redact("D / ED / AB / XY", url) == "<redacted> / <redacted> / <redacted> / <redacted>"


def test_a_long_token_is_redacted_inside_other_text() -> None:
    assert rpc_url.redact("tokenk3y9f8e7suffix", KEYED_URL) == "token<redacted>suffix"
    assert rpc_url.redact("xhunter2pwy", KEYED_URL) == "x<redacted>y"


def test_a_short_credential_does_not_rewrite_a_placeholder() -> None:
    url = "https://red:act@rpc.invalid/v1"
    once = rpc_url.redact("denied red / act; key <redacted> stays", url)

    assert once == "denied <redacted> / <redacted>; key <redacted> stays"
    assert rpc_url.redact(once, url) == once
    assert once.replace("<redacted>", "").count("<") == once.replace("<redacted>", "").count(">") == 0


def test_text_uncovered_by_a_replacement_does_not_start_to_match() -> None:
    url = "https://rpc.invalid/ab/k3y9f8e7?apikey=s3cr3t-value"
    once = rpc_url.redact("k3y9f8e7ab abk3y9f8e7 s3cr3t-valueapikey=zz", url)

    assert once == "<redacted>ab ab<redacted> <redacted>apikey=zz"
    assert rpc_url.redact(once, url) == once


def test_percent_encoded_tokens_are_redacted_as_written_and_decoded() -> None:
    url = "https://user%40name:pass%23word@rpc.invalid/v1?key=a%2Bb+c"
    message = "denied user@name with pass#word (sent as user%40name / pass%23word); value a+b c or a%2Bb+c"
    expected = "denied <redacted> with <redacted> (sent as <redacted> / <redacted>); value <redacted> or <redacted>"

    assert rpc_url.redact(message, url) == expected


def test_a_query_parameter_without_a_value_is_redacted_as_a_token() -> None:
    assert rpc_url.redact("token t0ken-only refused", "https://rpc.invalid/v1?t0ken-only") == "token <redacted> refused"


def test_several_endpoints_are_redacted_together_and_unusable_entries_are_ignored() -> None:
    message = "bundler bundler.invalid and node node.invalid disagree on key=1"
    urls = ("https://bundler.invalid/rpc", "", "unused", "https://node.invalid/v1?key=abc", "https://[::1")

    assert rpc_url.redact(message, *urls) == "bundler <redacted> and node <redacted> disagree on key=<redacted>"
    assert rpc_url.redact("unused parameter", "unused") == "unused parameter"
    assert rpc_url.redact(f"cannot reach {KEYED_URL}") == "cannot reach <redacted>"


def test_redaction_precedes_truncation() -> None:
    secret = "k3y9f8e7"
    for offset in range(0, 40):
        message = "e" * offset + " " + KEYED_URL + " and /v2/" + secret
        for limit in range(0, len(message) + 2):
            cut = rpc_url.redact_and_truncate(message, limit, KEYED_URL)
            assert len(cut) <= limit
            assert not any(part in cut for part in ("http", "alice", "hunter2pw", "rpc.invalid", secret))
            # The cut never ends inside a placeholder, so nothing after it looks like a broken tag.
            assert cut.replace("<redacted>", "").count("<") == 0
            assert rpc_url.redact(message, KEYED_URL).startswith(cut)


def test_truncation_keeps_a_short_message_and_a_whole_placeholder() -> None:
    assert rpc_url.redact_and_truncate("AA23 reverted", 300) == "AA23 reverted"
    assert rpc_url.redact_and_truncate("x" * 1000, 300) == "x" * 300
    assert rpc_url.redact_and_truncate("to rpc.invalid", 13, KEYED_URL) == "to <redacted>"
    assert rpc_url.redact_and_truncate("to rpc.invalid", 12, KEYED_URL) == "to "
    assert rpc_url.redact_and_truncate("to rpc.invalid now", 14, KEYED_URL) == "to <redacted> "
