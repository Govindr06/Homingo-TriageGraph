"""Security validators and SSRF protection helpers."""

from urllib.parse import urlparse


BLOCKED_HOSTS = {"127.0.0.1", "localhost", "169.254.169.254", "0.0.0.0"}


def is_safe_public_url(target_url: str) -> bool:
    parsed = urlparse(target_url)
    if parsed.scheme != "https":
        return False
    host = (parsed.hostname or "").lower()
    if not host or host in BLOCKED_HOSTS or host.startswith("10.") or host.startswith("192.168."):
        return False
    return True
