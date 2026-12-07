"""Remove URL credentials before a probe result is stored or printed.

The live request still uses the original URL. Only retained text is scrubbed.
Schemeless, one-slash, and scheme-relative URLs are scrubbed too: a missing
``://`` is not a reason to keep a query token or userinfo.
"""
import re
import urllib.parse

_EXACT = {"token", "key", "api_key", "secret", "password", "auth", "signature"}
_COMPONENT = {"token", "key", "secret", "password", "auth", "signature"}
_REDACTED = "***"


def is_sensitive_param(name):
    if not isinstance(name, str) or not name:
        return False
    normalized = name.lower().replace("-", "_")
    if normalized in _EXACT:
        return True
    return any(part in _COMPONENT for part in normalized.split("_"))


_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def _prepare_for_parse(url):
    """Return ``(parseable, mode, prefix)`` so userinfo and query are visible.

    ``urlsplit`` only treats userinfo as the authority when ``//`` is present.
    Prepend a dummy scheme, or insert the missing slash. ``_restore_shape``
    strips that change so the stored URL keeps the caller's shape.
    """
    if "://" in url:
        return url, "asis", ""
    match = _SCHEME.match(url)
    if match and url[match.end():match.end() + 1] == "/" and not url[match.end():].startswith("//"):
        prefix = url[:match.end()]
        return prefix + "/" + url[match.end():], "one-slash", prefix
    if url.startswith("//"):
        return "http:" + url, "scheme-relative", "http:"
    return "http://" + url, "schemeless", "http://"


def _restore_shape(redacted, mode, prefix):
    if mode == "asis":
        return redacted
    marker = prefix + "//" if mode == "one-slash" else prefix
    if redacted.lower().startswith(marker.lower()):
        if mode == "one-slash":
            return prefix + "/" + redacted[len(marker):]
        return redacted[len(prefix):]
    return redacted


def _looks_like_url(url):
    """True when ``url`` might carry userinfo or a query, not prose.

    Socket errors such as ``[WinError 10054] ...`` must not be parsed: ``urlsplit``
    treats the brackets as an IPv6 authority and raises.
    """
    if "://" in url or url.startswith("/") or "@" in url or "?" in url or "#" in url:
        return True
    match = _SCHEME.match(url)
    return match is not None and "/" in url[match.end():]


def redact_url(url):
    """Return ``url`` with userinfo and sensitive query values replaced."""
    if not isinstance(url, str) or not url:
        return url
    url = _cut_controls(url)
    if not _looks_like_url(url):
        return url
    try:
        prepared, mode, prefix = _prepare_for_parse(url)
        parts = urllib.parse.urlsplit(prepared)
        netloc = parts.netloc
        if parts.username is not None or parts.password is not None:
            host = parts.hostname or ""
            if ":" in host and not host.startswith("["):
                host = f"[{host}]"
            port = f":{parts.port}" if parts.port else ""
            if parts.password is not None:
                netloc = f"{_REDACTED}:{_REDACTED}@{host}{port}"
            else:
                netloc = f"{_REDACTED}@{host}{port}"
        query = _redact_query(parts.query)
        fragment = _redact_query(parts.fragment) if "=" in (parts.fragment or "") else parts.fragment
    except ValueError:
        return _redact_query_tails(url)
    if netloc == parts.netloc and query == parts.query and fragment == parts.fragment:
        return url
    rebuilt = urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, fragment or ""))
    return _restore_shape(rebuilt, mode, prefix)


def _redact_query_tails(url):
    """Redact ``?query`` and ``#fragment`` when authority parsing fails."""
    def _tail(text, mark):
        head, sep, tail = text.partition(mark)
        if not sep:
            return text
        rest, frag_sep, frag = tail.partition("#") if mark == "?" else (tail, "", "")
        redacted = _redact_query(rest)
        if mark == "?" and frag_sep:
            frag_redacted = _redact_query(frag) if "=" in frag else frag
            return f"{head}?{redacted}#{frag_redacted}"
        return f"{head}{mark}{redacted}"

    return _tail(_tail(url, "?"), "#")


def secret_values(url):
    if not isinstance(url, str) or not url:
        return []
    try:
        prepared, _mode, _prefix = _prepare_for_parse(_cut_controls(url))
        parts = urllib.parse.urlsplit(prepared)
    except ValueError:
        return []
    values = []
    if parts.password:
        values.append(urllib.parse.unquote(parts.password))
    for key, value in urllib.parse.parse_qsl(parts.query, keep_blank_values=True):
        if is_sensitive_param(key) and value:
            values.append(value)
            raw = _raw_query_value(parts.query, key)
            if raw and raw not in values:
                values.append(raw)
    return [value for value in values if len(value) >= 4]


def scrub_text(text, urls=()):
    if not isinstance(text, str) or not text:
        return text
    for url in urls:
        if not isinstance(url, str) or not url:
            continue
        redacted = redact_url(url)
        if redacted:
            text = text.replace(url, redacted)
        for value in secret_values(url):
            text = text.replace(value, _REDACTED)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in text):
        text = _cut_controls(text)
    return text


def _cut_controls(text):
    for index, ch in enumerate(text):
        if ord(ch) < 32 or ord(ch) == 127:
            return text[:index]
    return text


def scrub_obj(value, urls=()):
    if isinstance(value, str):
        value = redact_url(value)
        return scrub_text(value, urls)
    if isinstance(value, list):
        return [scrub_obj(item, urls) for item in value]
    if isinstance(value, dict):
        return {key: scrub_obj(item, urls) for key, item in value.items()}
    return value


def _redact_query(query):
    if not query:
        return query
    items = []
    for piece in query.split("&"):
        if "=" not in piece:
            items.append(piece)
            continue
        name, _value = piece.split("=", 1)
        if is_sensitive_param(urllib.parse.unquote_plus(name)):
            items.append(f"{name}={_REDACTED}")
        else:
            items.append(piece)
    return "&".join(items)


def _raw_query_value(query, key):
    for piece in query.split("&"):
        if "=" not in piece:
            continue
        name, value = piece.split("=", 1)
        if urllib.parse.unquote_plus(name) == key:
            return urllib.parse.unquote(value)
    return None
