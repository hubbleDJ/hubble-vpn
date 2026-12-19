"""Subscription-to-display-metadata adapter for the Hvpn preview.

Imports and parse_catalog have no side effects. fetch_catalog performs one
explicit, bounded HTTPS read; neither path writes to disk. Connection details
are used only while parsing and hashing identities; the result is id/name/type.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import queue
import re
import socket
import ssl
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.parse import urljoin
from subscriptions import _vless_encryption_private_values


MAX_BODY = 2 * 1024 * 1024
MAX_SERVERS = 2000
TYPES = {
    "vless": "VLESS", "vmess": "VMess", "trojan": "Trojan",
    "ss": "Shadowsocks", "shadowsocks": "Shadowsocks",
    "hysteria": "Hysteria", "hysteria2": "Hysteria2", "hy2": "Hysteria2",
    "tuic": "TUIC",
}
PRIVATE_KEYS = {
    "id", "uuid", "password", "passwd", "private_key", "public_key",
    "short_id", "server_name", "server", "address", "add", "host", "key",
    "publickey", "shortid", "servername", "sni", "token", "auth", "pbk", "sid",
    "username", "user", "auth_str", "obfs-password", "pinsha256", "pinnedpeercertsha256",
}


class CatalogError(ValueError):
    """Safe, constant error messages; never includes remote input."""


class CatalogFetchError(CatalogError):
    """Safe subscription download failure."""


def _validated_url(url: str):
    if not isinstance(url, str) or not url or len(url) > 8192 or any(ord(c) <= 32 for c in url):
        raise CatalogError("Укажите корректную HTTPS-ссылку подписки")
    try:
        parsed = urlsplit(url)
        if (parsed.scheme.lower() != "https" or not parsed.hostname or
                parsed.username is not None or parsed.password is not None or parsed.fragment):
            raise ValueError
        port = parsed.port or 443
        if not 1 <= port <= 65535:
            raise ValueError
        hostname = parsed.hostname.encode("idna").decode("ascii")
        if hostname.rstrip(".").lower() == "localhost" or hostname.lower().endswith(".localhost"):
            raise ValueError
        try:
            if not _public_ip(ipaddress.ip_address(hostname)):
                raise ValueError
        except ValueError:
            # A non-IP hostname is resolved and checked before connecting.
            if re.fullmatch(r"[0-9.:]+", hostname) or ":" in hostname:
                raise
        return parsed, hostname, port
    except (ValueError, UnicodeError):
        raise CatalogError("Нужна HTTPS-ссылка на общедоступный сервер без логина и пароля в адресе") from None


def _public_ip(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return _public_ip(address.ipv4_mapped)
    return address.is_global and not (address.is_multicast or address.is_reserved or address.is_unspecified)


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise CatalogFetchError("Сервер подписки не ответил вовремя")
    return remaining


def _resolve_public(hostname: str, port: int, deadline: float):
    result = queue.Queue(maxsize=1)

    def resolve():
        try:
            result.put(socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM))
        except Exception:
            result.put(None)

    # The platform resolver itself has no portable timeout. A daemon thread
    # bounds the request without keeping the preview alive on resolver stalls.
    threading.Thread(target=resolve, daemon=True).start()
    try:
        records = result.get(timeout=_remaining(deadline))
    except queue.Empty:
        raise CatalogFetchError("Сервер подписки не ответил вовремя") from None
    if not records:
        raise CatalogFetchError("Не удалось определить адрес сервера подписки")
    try:
        if any(not _public_ip(ipaddress.ip_address(item[4][0])) for item in records):
            raise CatalogFetchError("Подписка должна находиться на общедоступном сервере")
    except ValueError:
        raise CatalogFetchError("Не удалось проверить адрес сервера подписки") from None
    return records[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname: str, port: int, record, deadline: float):
        super().__init__(hostname, port, timeout=_remaining(deadline), context=ssl.create_default_context())
        self._record = record
        self._deadline = deadline
        self._deadline_timer = None

    def connect(self):
        family, socktype, proto, _, address = self._record
        raw = socket.socket(family, socktype, proto)
        try:
            raw.settimeout(_remaining(self._deadline))
            raw.connect(address)  # Numeric, already validated IP; no second DNS lookup.
            raw.settimeout(_remaining(self._deadline))
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
            active_socket = self.sock

            def expire():
                try:
                    active_socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

            # Socket timeouts alone do not bound a slow-drip HTTP response.
            self._deadline_timer = threading.Timer(_remaining(self._deadline), expire)
            self._deadline_timer.daemon = True
            self._deadline_timer.start()
        except BaseException:
            raw.close()
            raise

def fetch_subscription_bytes(url: str, *, max_body=None, timeout=15) -> bytes:
    """Bounded HTTPS read for user and scheduled updates, with pinned public IP and no proxies.

    Every redirect is revalidated. TLS validates the original hostname while the
    connection uses exactly the checked IP. Nothing is written or logged.
    """
    _validated_url(url)
    maximum = MAX_BODY if max_body is None else max_body
    if type(maximum) is not int or not 1 <= maximum <= 100 * 1024 * 1024 or not 0 < timeout <= 90:
        raise CatalogFetchError('Некорректные ограничения загрузки')
    deadline = time.monotonic() + timeout
    try:
        for redirect in range(4):
            parsed, hostname, port = _validated_url(url)
            record = _resolve_public(hostname, port, deadline)
            connection = _PinnedHTTPSConnection(hostname, port, record, deadline)
            try:
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                connection.request("GET", path, headers={
                    "User-Agent": "HvpnWeb/2.0",
                    "Accept": "text/plain, application/json;q=0.9, */*;q=0.1",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                })
                connection.sock.settimeout(_remaining(deadline))
                response = connection.getresponse()
                if response.status in {301, 302, 303, 307, 308}:
                    location = response.getheader("Location")
                    if not location or redirect == 3:
                        raise CatalogFetchError("Слишком много перенаправлений подписки")
                    url = urljoin(url, location)
                    _validated_url(url)
                    continue
                if response.status != 200:
                    raise CatalogFetchError("Сервер не отдал подписку; проверьте ссылку и срок её действия")
                content_length = response.getheader("Content-Length")
                if content_length and (not content_length.isdigit() or int(content_length) > maximum):
                    raise CatalogFetchError("Подписка превышает допустимый размер")
                chunks = []
                size = 0
                while True:
                    # HTTPResponse may detach the socket for Connection: close,
                    # so use the response's underlying socket if needed.
                    active_socket = connection.sock or getattr(getattr(response.fp, "raw", None), "_sock", None)
                    if active_socket:
                        active_socket.settimeout(_remaining(deadline))
                    else:
                        _remaining(deadline)
                    chunk = response.read(min(65536, maximum + 1 - size))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    size += len(chunk)
                    if size > maximum:
                        raise CatalogFetchError("Подписка превышает допустимый размер")
                _remaining(deadline)
                return b"".join(chunks)
            finally:
                # getresponse() can call connection.close() after headers while
                # its response still owns the socket. Keep the absolute timer
                # alive until the body read is finished, then cancel it here.
                timer = getattr(connection, "_deadline_timer", None)
                if timer:
                    timer.cancel()
                connection.close()
    except CatalogError:
        raise
    except Exception:
        # TLS/socket/HTTP exceptions can include sensitive remote addresses.
        raise CatalogFetchError("Не удалось загрузить подписку по HTTPS") from None
    raise CatalogFetchError("Не удалось загрузить подписку по HTTPS")


def fetch_catalog(url: str) -> list[dict[str, str]]:
    return parse_catalog(fetch_subscription_bytes(url))


def _decode_base64(value: str) -> str:
    compact = "".join(value.split())
    raw = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_", validate=True)
    return raw.decode("utf-8-sig")


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _private_values(value: object, key: str = "") -> list[str]:
    if isinstance(value, dict):
        return [item for k, v in value.items() for item in _private_values(v, k.lower())]
    if isinstance(value, list):
        return [item for v in value for item in _private_values(v, key)]
    if key == 'encryption':
        return _vless_encryption_private_values(value)
    return [value] if key in PRIVATE_KEYS and isinstance(value, str) and value else []


def _safe_name(value: object, private: list[str], kind: str) -> str:
    label = value if isinstance(value, str) else ""
    label = re.sub(r"[a-z][a-z0-9+.-]*://[^\s<>]+", "<redacted>", label, flags=re.I)
    label = re.sub(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", "<redacted>", label, flags=re.I)
    # Provider-controlled display labels can accidentally repeat credentials.
    for secret in sorted(set(private), key=len, reverse=True):
        if secret:
            label = label.replace(secret, "<redacted>")
    label = "".join(c for c in label if ord(c) >= 32 and ord(c) != 127)
    return label.strip()[:200] or f"Сервер {kind}"


def _row(protocol: str, host: object, port: object, credentials: object,
         label: object, private: list[str]) -> dict[str, str]:
    if not isinstance(host, str) or not host or any(c.isspace() or ord(c) < 32 for c in host):
        raise ValueError
    if isinstance(port, bool):
        raise ValueError
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError
    kind = TYPES[protocol]
    identity = _canonical([kind.lower(), host.lower(), port, credentials])
    return {
        "id": "server_" + hashlib.sha256(identity.encode()).hexdigest()[:32],
        "name": _safe_name(label, private + [host], kind),
        "type": kind,
    }


def _uri_row(uri: str) -> dict[str, str] | None:
    protocol = uri.partition(":")[0].lower()
    if protocol not in TYPES:
        return None
    if protocol == "vmess":
        payload, _, fragment = uri[8:].partition("#")
        config = json.loads(_decode_base64(payload))
        if not isinstance(config, dict) or not config.get("id"):
            raise ValueError
        return _row(protocol, config.get("add"), config.get("port"), config["id"],
                    config.get("ps") or unquote(fragment), _private_values(config))
    if protocol in {"ss", "shadowsocks"}:
        content, _, fragment = uri.split("://", 1)[1].partition("#")
        # Both SIP002 (base64 userinfo) and legacy (base64 full authority).
        if "@" not in content:
            content = _decode_base64(content.split("?", 1)[0])
        parsed = urlsplit("ss://" + content)
        userinfo = parsed.netloc.rsplit("@", 1)[0]
        if ":" not in userinfo:
            userinfo = _decode_base64(userinfo)
        method, separator, password = unquote(userinfo).partition(":")
        if not separator or not method or not password:
            raise ValueError
        return _row(protocol, parsed.hostname, parsed.port, [method, password],
                    unquote(fragment), [password, userinfo])
    parsed = urlsplit(uri)
    parameters = parse_qs(parsed.query, max_num_fields=200)
    username = unquote(parsed.username or "")
    if not username and protocol == "hysteria":
        username = (parameters.get("auth") or [""])[0]
    if not username and protocol not in {"hy2", "hysteria2"}:
        raise ValueError
    password = unquote(parsed.password or "")
    private = [username, password] + _private_values(parameters)
    port = parsed.port or (443 if protocol in {"hy2", "hysteria2"} else None)
    return _row(protocol, parsed.hostname, port, [username, password],
                unquote(parsed.fragment), private)


def _json_rows(document: object) -> list[dict[str, str]]:
    if isinstance(document, list):
        return [row for entry in document for row in _json_rows(entry)]
    if not isinstance(document, dict):
        raise ValueError
    if "outbounds" in document:
        outbounds = document["outbounds"]
        if not isinstance(outbounds, list):
            raise ValueError
        rows = []
        for outbound in outbounds:
            if not isinstance(outbound, dict):
                raise ValueError
            entry = dict(outbound)
            entry.setdefault("remarks", document.get("remarks") or document.get("name"))
            rows.extend(_json_rows(entry))
        return rows
    protocol = str(document.get("protocol") or document.get("type") or "").lower()
    if protocol not in TYPES:
        return []
    label = document.get("remarks") or document.get("tag") or document.get("name")
    private = _private_values(document)
    if "server" in document:  # sing-box outbound
        credentials = {key: document[key] for key in (
            "uuid", "password", "username", "auth", "auth_str", "method") if key in document}
        if not credentials:
            raise ValueError
        return [_row(protocol, document.get("server"), document.get("server_port"), credentials, label, private)]
    settings = document.get("settings", {})  # Xray outbound
    if not isinstance(settings, dict):
        raise ValueError
    if protocol == "hysteria" and settings.get("version") == 2:
        auth = document.get("streamSettings", {}).get("hysteriaSettings", {}).get("auth", "")
        return [_row("hysteria2", settings.get("address"), settings.get("port"), auth, label, private)]
    endpoints = settings.get("vnext") if protocol in {"vless", "vmess"} else settings.get("servers")
    if not isinstance(endpoints, list):
        raise ValueError
    rows = []
    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            raise ValueError
        if protocol in {"vless", "vmess"}:
            users = endpoint.get("users", [])
            if not isinstance(users, list) or not users:
                raise ValueError
            credentials = [user.get("id") for user in users if isinstance(user, dict) and user.get("id")]
        else:
            credentials = [{key: endpoint[key] for key in ("password", "method") if key in endpoint}]
        if not credentials or any(not credential for credential in credentials):
            raise ValueError
        for credential in credentials:
            rows.append(_row(protocol, endpoint.get("address"), endpoint.get("port"), credential, label, private))
    return rows


def parse_catalog(body: bytes) -> list[dict[str, str]]:
    """Read plain/base64 URI subscriptions or Xray/sing-box JSON, offline.

    Unsupported informational lines are ignored. A malformed supported server
    invalidates the response, so the caller can retain a previous good snapshot.
    Only display metadata is returned; neither addresses nor access data survive.
    """
    if not isinstance(body, bytes) or len(body) > MAX_BODY:
        raise CatalogError("Подписка имеет неверный формат или слишком большой размер")
    try:
        if body.startswith(b"\x1f\x8b"):
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as archive:
                body = archive.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise CatalogError("Подписка слишком большого размера")
        text = body.decode("utf-8-sig").strip()
        if not text:
            raise CatalogError("Подписка пуста")
        if re.match(r"(?is)^\s*(?:<!doctype\s+html|<html\b)", text):
            raise CatalogError("Ссылка вернула HTML-страницу вместо списка серверов")
        if not text.startswith(("{", "[")) and "://" not in text:
            text = _decode_base64(text).strip()
        if not text:
            raise CatalogError("Подписка пуста")
        if re.match(r"(?is)^\s*(?:<!doctype\s+html|<html\b)", text):
            raise CatalogError("Ссылка вернула HTML-страницу вместо списка серверов")
        if text.startswith(("{", "[")):
            rows = _json_rows(json.loads(text))
        else:
            lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
            if len(lines) > MAX_SERVERS:
                raise CatalogError("В подписке слишком много строк")
            rows = [row for line in lines if (row := _uri_row(line)) is not None]
        if len(rows) > MAX_SERVERS:
            raise CatalogError("В подписке слишком много серверов")
        if not rows:
            raise CatalogError("В подписке не найдено поддерживаемых серверов")
        unique = {}
        for row in rows:
            unique.setdefault(row["id"], row)
        return list(unique.values())
    except CatalogError:
        raise
    except (ValueError, TypeError, KeyError, OverflowError, OSError, EOFError, RecursionError, binascii.Error):
        raise CatalogError("Не удалось прочитать формат подписки") from None
