"""Remove URL credentials before a probe result is stored or printed.

The live request still uses the original URL. Only retained text is scrubbed.
"""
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


def redact_url(url):
    """Return ``url`` with userinfo and sensitive query values replaced."""
    if not isinstance(url, str) or "://" not in url:
        return url
    url = _cut_controls(url)
    parts = urllib.parse.urlsplit(url)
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
    if netloc == parts.netloc and query == parts.query and fragment == parts.fragment:
        return url
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, query, fragment or ""))


def secret_values(url):
    if not isinstance(url, str) or "://" not in url:
        return []
    parts = urllib.parse.urlsplit(url)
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
        if "://" in value:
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
