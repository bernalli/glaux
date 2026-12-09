"""Validation and redaction of JSON-RPC endpoint URLs.

An endpoint URL may embed a credential: a user name and a password, an API key
in the path or in the query, a token in the fragment. Two rules follow, shared
by every tool that takes such a URL:

- `validate_rpc_url` accepts only a well-formed `https://` URL. Plain `http://`
  sends the credential and every request in the clear, so it is refused, also
  for a loopback host, unless the caller allows it explicitly. The error never
  echoes the URL.
- `redact` removes every echo of an endpoint from a message before the message
  is stored, printed or truncated.

What `redact` replaces with `<redacted>`, in one pass and ignoring case:

1. any `http://` or `https://` URL in the message, up to the next white space,
   whether or not it is a known endpoint;
2. the value of `key=value` for every query key of a known endpoint; the key
   stays, the value goes up to the next white space or `&`;
3. the tokens of a known endpoint, as written and percent-decoded: the network
   location, the host, the user name, the password, the fragment, every query
   value and every path segment, at any length.

A token of fewer than 8 characters is replaced only where it stands alone, that
is where no letter or digit touches it; a longer one is replaced anywhere. A
token that is a structural word of a URL (`rpc`, `api`, `v1`, ...) or a single
digit is never replaced on its own: it is not a secret, and replacing it would
corrupt ordinary text such as `JSON-RPC` or `code 1`. Inside a `key=value` pair
of rule 2 the value is replaced whatever it is.

Redacting a redacted message changes nothing. Classify a message on its raw
text and redact it once, before truncating it: `redact_and_truncate` does both
in that order, since a secret cut in half would no longer be recognized.
"""

import re
import urllib.parse

PLACEHOLDER = "<redacted>"

#: A token of fewer characters is redacted only between token boundaries.
_STANDALONE_BELOW = 8
#: Path segments and values that name the service, not a credential.
_STRUCTURAL_WORDS = frozenset({"rpc", "api", "jsonrpc", "json-rpc", "http", "https", "ws", "wss", "eth"})
_VERSION_TAG = re.compile(r"v\d{1,2}", re.IGNORECASE)
_ANY_URL = r"https?://\S+"
# No letter or digit touches the token, and neither does a placeholder: text that an earlier replacement uncovered
# must not start to match, or a second redaction would differ from the first.
_LEFT_BOUNDARY = r"(?<![A-Za-z0-9])(?<!<redacted>)"
_RIGHT_BOUNDARY = r"(?![A-Za-z0-9])(?!<redacted>)"


def validate_rpc_url(url: str, *, allow_insecure_http: bool = False) -> None:
    """Raise ValueError unless `url` is a well-formed `https://` URL; the message never echoes the URL.

    `http://` is accepted only with `allow_insecure_http`, also for a loopback host.
    """
    if not isinstance(url, str) or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
        raise ValueError("the RPC URL must not contain whitespace or control characters")
    try:
        parts = urllib.parse.urlsplit(url)
        hostname, _port = parts.hostname, parts.port  # reading the port validates it
    except ValueError:
        raise ValueError("the RPC URL has an invalid host or port") from None
    scheme = parts.scheme.lower()
    if scheme == "http" and not allow_insecure_http:
        raise ValueError("the RPC URL must start with https://; plain http:// has to be allowed explicitly")
    if scheme not in {"http", "https"}:
        raise ValueError("the RPC URL must start with https://")
    if not hostname:
        raise ValueError("the RPC URL must name a host")


def _forms(value: str | None, *, query: bool = False) -> set[str]:
    """Return `value` as written and percent-decoded (`+` as a space in a query); nothing for an empty value."""
    if not value:
        return set()
    decoded = urllib.parse.unquote_plus(value) if query else urllib.parse.unquote(value)
    return {value, decoded} - {""}


def _is_benign(token: str) -> bool:
    """Tell whether `token` is a structural word of a URL or a single digit, which is never redacted on its own."""
    if token.lower() in _STRUCTURAL_WORDS or _VERSION_TAG.fullmatch(token) is not None:
        return True
    return len(token) == 1 and token.isascii() and token.isdigit()


def _endpoint_parts(url: str) -> tuple[set[str], set[str]]:
    """Return the tokens of one endpoint to redact wherever they are echoed, and its query keys.

    A string that is not an http(s) URL with a host has no parts: it cannot be an endpoint.
    """
    try:
        parts = urllib.parse.urlsplit(url)
        hostname, username, password = parts.hostname, parts.username, parts.password
    except ValueError:
        return set(), set()
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        return set(), set()
    tokens = {parts.netloc} | _forms(hostname) | _forms(username) | _forms(password) | _forms(parts.fragment)
    keys: set[str] = set()
    for pair in parts.query.split("&"):
        key, separator, value = pair.partition("=")
        if separator:
            keys |= _forms(key, query=True)
            tokens |= _forms(value, query=True)
        else:
            # A parameter without `=` may be the credential itself.
            tokens |= _forms(key, query=True)
    for segment in parts.path.split("/"):
        tokens |= _forms(segment)
    return {token for token in tokens if not _is_benign(token)}, keys


def _longest_first(items: set[str]) -> list[str]:
    """Return `items` in a fixed order, the longest first: at one position the longest echo wins."""
    return sorted(items, key=lambda item: (-len(item), item))


def redact(text: str, *urls: str) -> str:
    """Return `text` without any URL and without the echoes of the endpoints `urls`.

    Every replacement is made in one pass, so that a replacement is never scanned again; the placeholder is the
    first alternative and maps to itself, which keeps a short token such as `red` from rewriting a placeholder
    that is already in the text. An empty or non-http(s) entry of `urls` is ignored.
    """
    if not text:
        return text
    tokens: set[str] = set()
    keys: set[str] = set()
    for url in urls:
        if isinstance(url, str) and url:
            found_tokens, found_keys = _endpoint_parts(url)
            tokens |= found_tokens
            keys |= found_keys
    alternatives = [re.escape(PLACEHOLDER), f"(?P<url>{_ANY_URL})"]
    if keys:
        names = "|".join(re.escape(key) for key in _longest_first(keys))
        alternatives.append(rf"(?P<pair>{_LEFT_BOUNDARY}(?:{names})=)[^\s&]*")
    for token in _longest_first(tokens):
        escaped = re.escape(token)
        standalone = len(token) < _STANDALONE_BELOW
        alternatives.append(_LEFT_BOUNDARY + escaped + _RIGHT_BOUNDARY if standalone else escaped)
    pattern = re.compile("|".join(alternatives), re.IGNORECASE)

    def replace(match: re.Match[str]) -> str:
        # Only a `key=value` pair keeps a part of the match: its key.
        return match.group("pair") + PLACEHOLDER if match.lastgroup == "pair" else PLACEHOLDER

    return pattern.sub(replace, text)


def redact_and_truncate(text: str, limit: int, *urls: str) -> str:
    """Return `redact(text, *urls)` cut to at most `limit` characters, never ending inside a placeholder."""
    redacted = redact(text, *urls)
    if len(redacted) <= limit:
        return redacted
    cut = redacted[: max(limit, 0)]
    for size in range(min(len(PLACEHOLDER) - 1, len(cut)), 0, -1):
        start = len(cut) - size
        if redacted.startswith(PLACEHOLDER, start):
            return cut[:start]
    return cut
