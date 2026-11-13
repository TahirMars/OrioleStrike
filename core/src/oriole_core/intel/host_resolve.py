"""Resolve URL → normalized IPv4/IPv6 for OpenDir host aggregation."""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse


def hostname_from_url(url: str) -> str:
    host = (urlparse(url).hostname or "").strip().lower()
    return host


def normalize_ip(raw: str) -> str:
    return str(ipaddress.ip_address((raw or "").strip()))


def resolve_url_ip(url: str, *, timeout: float = 2.0) -> tuple[str, str]:
    """Return (ip_or_pending_key, hostname).

    Literal IPs return immediately. DNS failures yield ``pending:<host>``.
    """
    host = hostname_from_url(url)
    if not host:
        return "pending:unknown", ""
    try:
        return normalize_ip(host), host
    except ValueError:
        pass
    try:
        old = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        finally:
            socket.setdefaulttimeout(old)
        for info in infos:
            addr = info[4][0]
            try:
                return normalize_ip(addr), host
            except ValueError:
                continue
    except OSError:
        pass
    return f"pending:{host}", host
