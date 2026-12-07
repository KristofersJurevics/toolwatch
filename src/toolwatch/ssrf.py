"""Reject probe destinations that are not public HTTP(S) URLs.

Ambiguous IPv4 literals are parsed before any socket is opened. Some HTTP stacks
accept decimal, hex, and octal forms of loopback, so a string check for
``127.0.0.1`` is not enough.
"""
import ipaddress
import socket
import urllib.parse

class UnsafeURL(ValueError):
    """Destination is not allowed for a probe."""


_EXTRA_V4 = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT; often used on the local network
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("192.0.0.0/24"),
)

_SPECIAL_EXACT = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.google.com",
}
_SPECIAL_SUFFIXES = (".local", ".localhost", ".internal", ".localdomain")


def assert_safe_url(url, *, allow_private=False):
    """Return ``url`` if a probe may use it. Raises ``UnsafeURL`` otherwise.

    ``allow_private`` permits loopback, RFC1918, link-local, and special-use
    names. It does not permit non-HTTP schemes, URLs with credentials, or
    URLs that contain control characters. The error text does not echo the
    URL. DNS failure is not an SSRF block: it raises ``socket.gaierror`` so
    the probe can record the target as down.
    """
    if not isinstance(url, str) or not url:
        raise UnsafeURL("URL is required")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise UnsafeURL("URL contains control characters")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https"):
        raise UnsafeURL("only http and https URLs are allowed")
    if parts.username or parts.password:
        raise UnsafeURL("credentials in URLs are not allowed")
    host = parts.hostname
    if not host:
        raise UnsafeURL("URL has no host")
    host_l = host.lower().rstrip(".")
    ip = _parse_ip_literal(host_l)
    if ip is not None:
        _reject_ip(ip, allow_private=allow_private)
        return url
    if _is_special_use_name(host_l):
        if not allow_private:
            raise UnsafeURL("special-use hostname blocked")
        return url
    port = parts.port or (443 if parts.scheme == "https" else 80)
    try:
        infos = socket.getaddrinfo(host_l, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise
    addresses = []
    for info in infos:
        try:
            addresses.append(ipaddress.ip_address(info[4][0]))
        except ValueError as exc:
            raise UnsafeURL("DNS returned an unreadable address") from exc
    if not addresses:
        raise UnsafeURL("DNS returned no addresses")
    for address in addresses:
        _reject_ip(address, allow_private=allow_private)
    return url


def pinned_address(url, *, allow_private=False):
    """Return ``(ip, port, hostname)`` after the same checks as ``assert_safe_url``.

    Callers must connect to ``ip``, not ``hostname``, so a DNS change between
    this check and ``connect`` cannot retarget the socket.
    """
    assert_safe_url(url, allow_private=allow_private)
    parts = urllib.parse.urlsplit(url)
    host = parts.hostname.lower().rstrip(".")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    literal = _parse_ip_literal(host)
    if literal is not None:
        return str(literal), port, host
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for info in infos:
        address = ipaddress.ip_address(info[4][0])
        if allow_private or _is_public(address):
            return str(address), port, host
    raise UnsafeURL("private or non-public network address blocked")


def _is_special_use_name(host):
    return host in _SPECIAL_EXACT or host.endswith(_SPECIAL_SUFFIXES)


_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPAT = ipaddress.ip_network("::/96")


def _embedded_ipv4(ip):
    """IPv4 carried inside an IPv6 address that a gateway may translate."""
    if ip.version != 6:
        return None
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    if ip in _NAT64 or ip in _V4_COMPAT:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def _reject_ip(ip, *, allow_private):
    if allow_private:
        return
    if not _is_public(ip):
        raise UnsafeURL("private or non-public network address blocked")


def _is_public(ip):
    embedded = _embedded_ipv4(ip)
    if embedded is not None:
        return _is_public(embedded)
    if not ip.is_global:
        return False
    if ip.version == 4 and any(ip in net for net in _EXTRA_V4):
        return False
    return True


def _parse_ip_literal(host):
    if not host or any(c in host for c in "\\/%"):
        return None
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _parse_ipv4_loose(host)


def _parse_ipv4_loose(host):
    if ":" in host:
        return None
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return None
    numbers = []
    for part in parts:
        number = _parse_ipv4_part(part)
        if number is None:
            return None
        numbers.append(number)
    try:
        if len(numbers) == 1:
            packed = numbers[0]
            if not 0 <= packed <= 0xFFFFFFFF:
                return None
        elif len(numbers) == 2:
            if numbers[0] > 255 or numbers[1] > 0xFFFFFF:
                return None
            packed = (numbers[0] << 24) | numbers[1]
        elif len(numbers) == 3:
            if numbers[0] > 255 or numbers[1] > 255 or numbers[2] > 0xFFFF:
                return None
            packed = (numbers[0] << 24) | (numbers[1] << 16) | numbers[2]
        else:
            if any(n > 255 for n in numbers):
                return None
            packed = (numbers[0] << 24) | (numbers[1] << 16) | (numbers[2] << 8) | numbers[3]
    except (TypeError, ValueError):
        return None
    return ipaddress.IPv4Address(packed)


def _parse_ipv4_part(part):
    if not part:
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part[0] == "0" and all(c in "01234567" for c in part):
            return int(part, 8)
        if part.isdigit():
            return int(part, 10)
    except ValueError:
        return None
    return None
