"""VLESS parsing and bounded subscription decoding. No network or storage side effects."""

from __future__ import annotations

import base64
import binascii
import gzip
import hashlib
import io
import json
import re
from urllib.parse import parse_qs, unquote, urlsplit
import uuid


MAX_DOWNLOAD = 4 * 1024 * 1024
MAX_NODES = 5000


# Deliberate compatibility policy, not an inferred mapping into Xray. These
# extensions are not specified by the VLESS URI standard (XTLS discussion 716).
# Retain their exact values privately and disclose non-application in the UI.
# Never generalize this allow-list to arbitrary unknown options or x-* fields.
COMPATIBILITY_PARAMETERS = frozenset({
    "x-durev-block", "x-durev-prio", "x-durev-sni-change", "x-durev-type",
    "x-durev-fixed", "concurrency",
})
COMPATIBILITY_WARNINGS = {
    "durev": "Поля Durev сохранены, но не применяются. Используются стандартные параметры ссылки; SNI, приоритет и правила не меняются.",
    "concurrency": "concurrency сохранён, но не применяется: его назначение в этой ссылке не подтверждено. Mux и XHTTP XMUX автоматически не настраиваются.",
}
XHTTP_LEGACY_WARNING = 'extra.scMaxConcurrentPosts — устаревший параметр XHTTP; современные версии Xray его не применяют.'


class SubscriptionError(ValueError):
    """A safe error message, without remote URLs, bodies or credentials."""






def _public_label(value, private_values=()):
    """Provider labels are untrusted and may accidentally contain credentials."""
    value = str(value)
    value = re.sub(r"(?:https?|vless|vmess|trojan|ss|hy2|hysteria2)://[^\s<>]+", "<redacted>", value, flags=re.I)
    value = re.sub(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", "<redacted>", value, flags=re.I)
    for private in sorted(set(private_values), key=len, reverse=True):
        if isinstance(private, str) and len(private) >= 8:
            value = value.replace(private, "<redacted>")
    value = "".join(c for c in value if ord(c) >= 32 and ord(c) != 127)
    return value[:200] or "Без названия"


VLESS_TRANSPORTS = frozenset({"tcp", "ws", "xhttp", "grpc"})
_PUBLIC_VLESS_QUERY_VALUES = {
    "type": VLESS_TRANSPORTS,
    "security": frozenset({"none", "tls", "reality"}),
    "encryption": frozenset({"none"}),
    "headerType": frozenset({"none"}),
}


def _query_private_values(parameters, scheme):
    """Keep fixed VLESS protocol names and short numeric provider labels visible.

    Both the parameter name and its value must be recognized. In particular,
    an unknown option or a credential containing 'tls' must still be hidden.
    HTTPS subscription query parameters never receive this exemption.
    """
    def public(name, value):
        if scheme != "vless":
            return False
        # A provider may number its display labels with the same small integer.
        # Never exempt the same value in a credential or an unknown parameter.
        if name == "concurrency":
            return re.fullmatch(r"[0-9]{1,3}", value) is not None
        if name == "x-durev-prio":
            return re.fullmatch(r"-?[0-9]{1,3}", value) is not None
        return value.lower() in _PUBLIC_VLESS_QUERY_VALUES.get(name, ())

    private = [value for name, values in parameters.items() for value in values
               if not public(name, value)]
    for value in parameters.get("encryption", []):
        private.extend(_vless_encryption_private_values(value))
    return private


def _vless_encryption_private_values(value):
    """The encryption string contains a server authentication key, not a label."""
    if not isinstance(value, str) or value == "none":
        return []
    return [value] + [part for part in value.split('.')[3:] if len(part) >= 20]


def supported_vless_encryption(value):
    """Accept documented VLESS Encryption without rewriting any key or padding.

    Match Xray's native/xorpub/random and 0rtt/1rtt modes. Validate the final
    authentication key before invoking Xray; malformed strings must not reach
    the core's padding/key slicing code. No network or core process is needed.
    """
    if value == "none":
        return True
    if not isinstance(value, str) or len(value) > 4096:
        return False
    parts = value.split('.')
    if (len(parts) < 4 or parts[0] != 'mlkem768x25519plus'
            or parts[1] not in {'native', 'xorpub', 'random'}
            or parts[2] not in {'0rtt', '1rtt'}):
        return False
    key = parts[-1]
    if not re.fullmatch(r'[A-Za-z0-9_-]+', key):
        return False
    try:
        decoded = base64.b64decode(key + '=' * (-len(key) % 4), altchars=b'-_', validate=True)
    except (ValueError, binascii.Error):
        return False
    if len(decoded) not in (32, 1184):
        return False
    padding = parts[3:-1]
    if padding and len(padding) % 2 != 1:
        return False
    for index, block in enumerate(padding):
        if len(block) >= 20 or not re.fullmatch(r'[0-9]+-[0-9]+-[0-9]+', block):
            return False
        probability, low, high = map(int, block.split('-'))
        if probability > 100 or low > high:
            return False
        if index == 0 and (probability != 100 or low == 0):
            return False
    return True


def _url_private_values(url):
    if not isinstance(url, str):
        return []
    parsed = urlsplit(url)
    return ([url] + [unquote(x) for x in parsed.path.split("/") if len(x) >= 12]
            + _query_private_values(parse_qs(parsed.query), parsed.scheme))


def _node_private_values(record):
    values = list(record.get("unmapped_parameters", {}).values())
    values += list(record.get("compatibility_parameters", {}).values())
    outbound = record.get("outbound", {})
    for server in outbound.get("settings", {}).get("vnext", []):
        values.append(server.get("address", ""))
        values += [user.get("id", "") for user in server.get("users", [])]
        for user in server.get("users", []):
            values.extend(_vless_encryption_private_values(user.get("encryption")))
    stream = outbound.get("streamSettings", {})
    for name in ("realitySettings", "tlsSettings"):
        settings = stream.get(name, {})
        values += [settings.get(key, "") for key in ("publicKey", "password", "shortId", "serverName")]
    values.append(stream.get("wsSettings", {}).get("headers", {}).get("Host", ""))
    return [value for value in values if isinstance(value, str)]


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)






def validate_subscription_url(url):
    if not isinstance(url, str) or len(url) > 8192 or any(ord(c) < 32 for c in url):
        raise SubscriptionError("Некорректная ссылка подписки")
    try:
        parsed = urlsplit(url)
        valid = parsed.scheme.lower() == "https" and parsed.hostname and not parsed.username and not parsed.password and not parsed.fragment
        parsed.port
    except ValueError:
        valid = False
    if not valid:
        raise SubscriptionError("Для подписки требуется ссылка HTTPS без логина и пароля")
    return url






def decode_subscription(body, headers=None):
    headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    if isinstance(body, str):
        body = body.encode("utf-8")
    if not isinstance(body, bytes) or len(body) > MAX_DOWNLOAD:
        raise SubscriptionError("Подписка превышает допустимый размер или имеет неверный формат")
    if body.startswith(b"\x1f\x8b") or headers.get("content-encoding", "").lower() == "gzip":
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as archive:
                body = archive.read(MAX_DOWNLOAD + 1)
        except (OSError, EOFError):
            raise SubscriptionError("Некорректное сжатие подписки") from None
        if len(body) > MAX_DOWNLOAD:
            raise SubscriptionError("Распакованная подписка превышает допустимый размер")
    try:
        text = body.decode("utf-8-sig").strip()
    except UnicodeDecodeError:
        raise SubscriptionError("Неизвестная кодировка подписки") from None
    if not text:
        raise SubscriptionError("Подписка пуста; предыдущая версия сохранена")
    if "://" not in text:
        compact = "".join(text.split())
        try:
            text = base64.b64decode(compact + "=" * (-len(compact) % 4), altchars=b"-_", validate=True).decode("utf-8-sig").strip()
        except (ValueError, binascii.Error, UnicodeDecodeError):
            raise SubscriptionError("Подписка должна содержать ссылки VLESS или Base64") from None
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not lines or len(lines) > MAX_NODES:
        raise SubscriptionError("Подписка пуста или содержит слишком много серверов")
    return lines


def _fragment_settings(value):
    """Happ URI: length,interval,packets[,maxSplit]. No inferred defaults.

    https://github.com/HappDev/happ_su/blob/main/dev-docs/examples-of-links-and-parameters.md
    https://xtls.github.io/en/config/outbounds/freedom.html
    """
    parts = value.split(",")
    if len(parts) not in (3, 4):
        return None

    def valid_range(item, minimum):
        if not re.fullmatch(r"[0-9]+(?:-[0-9]+)?", item):
            return False
        values = [int(x) for x in item.split("-")]
        return all(minimum <= x <= 2147483647 for x in values) and values[0] <= values[-1]

    length, interval, packets = parts[:3]
    if not valid_range(length, 1) or not valid_range(interval, 0):
        return None
    if packets != "tlshello" and not valid_range(packets, 1):
        return None
    settings = {"length": length, "interval": interval, "packets": packets}
    if len(parts) == 4:
        if not valid_range(parts[3], 0):
            return None
        settings["maxSplit"] = parts[3]
    return settings


def _range_bounds(value):
    if type(value) is int:
        low = high = value
    elif isinstance(value, str) and re.fullmatch(r'[0-9]{1,10}(?:-[0-9]{1,10})?', value):
        parts = value.split('-')
        low, high = int(parts[0]), int(parts[-1])
    else:
        raise ValueError
    if not 0 <= low <= high <= 2147483647:
        raise ValueError
    return low, high


def _valid_xmux(options):
    if not isinstance(options, dict):
        return False
    ranges = {'maxConcurrency', 'maxConnections', 'cMaxReuseTimes',
              'hMaxRequestTimes', 'hMaxReusableSecs'}
    if set(options) - ranges - {'hKeepAlivePeriod'}:
        return False
    period = options.get('hKeepAlivePeriod', 0)
    if type(period) is not int or not -1 <= period <= 2147483647:
        return False
    # Xray allows either limit to be zero, but not two active limits.
    upper = {k: _range_bounds(options[k])[1] for k in ranges.intersection(options)}
    return not (upper.get('maxConcurrency') and upper.get('maxConnections'))


def _xhttp_extra(value):
    """Validated XHTTP options, passed intact as native extra; no external settings.

    https://github.com/XTLS/Xray-core/blob/main/infra/conf/transport_method.go
    Unmapped or invalid objects remain unsupported instead of losing options.
    """
    if not isinstance(value, str) or len(value) > 16384:
        return None
    def unique(pairs):
        result = {}
        for key, child in pairs:
            if key in result: raise ValueError
            result[key] = child
        return result
    try:
        extra = json.loads(value, object_pairs_hook=unique)
        if not isinstance(extra, dict): return None
        ranges = {'xPaddingBytes', 'scMaxEachPostBytes', 'scMinPostsIntervalMs',
                  'scMaxBufferedPosts', 'scStreamUpServerSecs', 'scMaxConcurrentPosts'}
        booleans = {'noGRPCHeader', 'noSSEHeader'}
        if set(extra) - ranges - booleans - {'xmux'}: return None
        if 'xmux' in extra and not _valid_xmux(extra['xmux']): return None
        if any(type(extra[k]) is not bool for k in booleans.intersection(extra)): return None
        for key in ranges.intersection(extra):
            child = extra[key]
            if key == 'scMaxBufferedPosts' and type(child) is not int: return None
            low, _ = _range_bounds(child)
            if key == 'xPaddingBytes' and low == 0 and child != 0: return None
        return extra
    except (ValueError, TypeError, RecursionError):
        return None


def parse_vless(uri):
    """Return private connection data. Unknown parameters are retained, never guessed."""
    try:
        parsed = urlsplit(uri)
        if parsed.scheme.lower() != "vless" or not parsed.hostname or not parsed.username or parsed.password:
            raise ValueError
        credential = str(uuid.UUID(unquote(parsed.username)))
        port = parsed.port
        if port is None or not 1 <= port <= 65535:
            raise ValueError
        host = parsed.hostname
        if any(c.isspace() or ord(c) < 32 for c in host):
            raise ValueError
        params = parse_qs(parsed.query, keep_blank_values=True, strict_parsing=False, max_num_fields=150)
        if any(len(values) != 1 for values in params.values()):
            raise ValueError
    except (ValueError, TypeError):
        raise SubscriptionError("Некорректная ссылка сервера; предыдущая версия сохранена") from None
    p = {key: values[0] for key, values in params.items()}
    network = p.get("type", "tcp").lower()
    if network not in VLESS_TRANSPORTS:
        raise SubscriptionError("В подписке есть неподдерживаемый транспорт; предыдущая версия сохранена")
    security = p.get("security", "none").lower()
    if security not in ("tls", "reality", "none"):
        raise SubscriptionError("В подписке есть неподдерживаемая защита; предыдущая версия сохранена")
    encryption = p.get("encryption", "none")
    if not supported_vless_encryption(encryption):
        raise SubscriptionError("Неподдерживаемое шифрование VLESS; предыдущая версия сохранена")
    known = {"type", "security", "encryption", "flow", "sni", "fp", "pbk", "sid", "spx", "alpn", "allowInsecure", "host", "path", "mode", "serviceName", "headerType", "mux", "muxConcurrency", "fragment"}
    extra = _xhttp_extra(p['extra']) if network == 'xhttp' and 'extra' in p else None
    if extra is not None: known.add('extra')
    if network == "grpc":
        known.add("authority")
    compatibility = {key: value for key, value in p.items() if key in COMPATIBILITY_PARAMETERS}
    if any(len(value) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value)
           for value in compatibility.values()):
        raise SubscriptionError("Некорректные дополнительные параметры подписки; предыдущая версия сохранена")
    unknown = {key: value for key, value in p.items() if key not in known and key not in compatibility}
    warnings = []
    if extra is not None and 'scMaxConcurrentPosts' in extra:
        warnings.append(XHTTP_LEGACY_WARNING)
    if unknown:
        warnings.append("Неизвестные параметры сохранены отдельно и не применяются")
    if any(key.startswith("x-durev-") for key in compatibility):
        warnings.append(COMPATIBILITY_WARNINGS["durev"])
    if "concurrency" in compatibility:
        warnings.append(COMPATIBILITY_WARNINGS["concurrency"])
    user = {"id": credential, "encryption": encryption}
    if p.get("flow"):
        user["flow"] = p["flow"]
    stream = {"network": network, "security": security}
    if security == "reality":
        if not p.get("pbk"):
            raise SubscriptionError("В Reality отсутствует публичный ключ; предыдущая версия сохранена")
        reality = {"serverName": p.get("sni", host), "fingerprint": p.get("fp", "chrome"), "publicKey": p["pbk"], "shortId": p.get("sid", "")}
        if p.get("spx"):
            reality["spiderX"] = p["spx"]
        stream["realitySettings"] = reality
    elif security == "tls":
        tls = {"serverName": p.get("sni", host)}
        if p.get("fp"):
            tls["fingerprint"] = p["fp"]
        if p.get("alpn"):
            tls["alpn"] = [item for item in p["alpn"].split(",") if item]
        insecure = p.get("allowInsecure", "false").lower()
        if insecure not in ("false", "0", "true", "1"):
            raise SubscriptionError("Некорректный параметр TLS; предыдущая версия сохранена")
        if insecure in ("true", "1"):
            tls["allowInsecure"] = True
            warnings.append("Подписка отключает проверку TLS-сертификата")
        stream["tlsSettings"] = tls
    if network == "ws":
        ws = {"path": p.get("path", "/")}
        if p.get("host"):
            ws["headers"] = {"Host": p["host"]}
        stream["wsSettings"] = ws
    elif network == "grpc":
        mode = p.get("mode", "gun")
        if mode not in ("gun", "multi"):
            unknown["mode"] = mode
        grpc = {"multiMode": mode == "multi"}
        for field in ("serviceName", "authority"):
            value = p.get(field, "")
            if len(value) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
                unknown[field] = value
            elif value:
                grpc[field] = value
        stream["grpcSettings"] = grpc
    elif network == "xhttp":
        mode = p.get("mode", "auto")
        if mode not in ("auto", "stream-one", "stream-up", "packet-up"):
            raise SubscriptionError("Неподдерживаемый режим XHTTP; предыдущая версия сохранена")
        stream["xhttpSettings"] = {"path": p.get("path", "/"), "mode": mode}
        if p.get("host"):
            stream["xhttpSettings"]["host"] = p["host"]
        if extra is not None:
            stream['xhttpSettings']['extra'] = extra
    if (p.get("headerType") or "none") != "none":
        raise SubscriptionError("Неподдерживаемый TCP headerType; предыдущая версия сохранена")
    if network != "grpc" and p.get("serviceName"):
        warnings.append("serviceName сохранён отдельно: он не применяется к этому транспорту")
        unknown["serviceName"] = p["serviceName"]
    outbound = {"protocol": "vless", "settings": {"vnext": [{"address": host, "port": port, "users": [user]}]}, "streamSettings": stream}
    features = []
    if encryption != "none":
        features.append("vless-encryption")
    if "mux" in p or "muxConcurrency" in p:
        mux_value = p.get("mux", "false").lower()
        if mux_value not in ("true", "1", "false", "0"):
            raise SubscriptionError("Некорректный параметр mux; предыдущая версия сохранена")
        try:
            concurrency = int(p.get("muxConcurrency", "8"))
            # Xray documents 0 as its default and -1 as disabling TCP mux.
            if not -1 <= concurrency <= 1024:
                raise ValueError
        except ValueError:
            raise SubscriptionError("Некорректный muxConcurrency; предыдущая версия сохранена") from None
        outbound["mux"] = {"enabled": mux_value in ("true", "1"), "concurrency": concurrency}
        features.append("mux")
    fragment = None
    if "fragment" in p:
        fragment = _fragment_settings(p["fragment"])
        if fragment is None:
            # A lone flag or unrecognized value is retained without inventing
            # length/interval/packet defaults.
            unknown["fragment"] = p["fragment"]
            warnings.append("fragment сохранён отдельно: для Xray нужны явные параметры фрагментации")
        features.append("fragment")
    # Include retained connection options in identity: two not-yet-mapped variants
    # must not collapse into one supposedly identical configuration.
    effective = {"outbound": outbound, "unmapped_parameters": unknown}
    if compatibility:
        effective["compatibility_parameters"] = compatibility
    if fragment is not None:
        effective["fragment"] = fragment
    digest = hashlib.sha256(_canonical(effective).encode()).hexdigest()
    node_id = "node_" + digest[:24]
    outbound["tag"] = node_id
    additional = []
    if fragment is not None:
        fragment_tag = "fragment_" + digest[:24]
        outbound["streamSettings"]["sockopt"] = {"dialerProxy": fragment_tag}
        additional.append({"tag": fragment_tag, "protocol": "freedom", "settings": {"fragment": fragment}})
    return {"id": node_id, "version_id": "version_" + digest, "name": unquote(parsed.fragment)[:200] or "Сервер VLESS", "original_uri": uri, "outbound": outbound, "additional_outbounds": additional, "fragment_settings": fragment, "unmapped_parameters": unknown, "compatibility_parameters": compatibility, "warnings": warnings, "protocol": "VLESS", "transport": network.upper(), "security": {"reality": "Reality", "tls": "TLS", "none": "None"}[security], "mode": p.get("mode") if network in ("xhttp", "grpc") else None, "features": features}
