"""Private Hvpn configuration storage. No networking or engine launch on import."""
from __future__ import annotations

import base64
import copy
import gzip
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
import uuid
from urllib.parse import parse_qs, unquote, urlsplit

from private_storage import private_json
from engines import EngineError, normalize_profile, import_work_profile, private_write, _read_regular, _inside
from subscription_catalog import CatalogError, _decode_base64, _uri_row, _json_rows, fetch_subscription_bytes
from subscriptions import VLESS_TRANSPORTS, parse_vless, supported_vless_encryption, _url_private_values, _query_private_values, COMPATIBILITY_PARAMETERS, COMPATIBILITY_WARNINGS, XHTTP_LEGACY_WARNING
from subscription_catalog import _safe_name
from h_vpn_ip_mode import validate_ip_mode
from h_vpn_probes import DEFAULT_PROBE_LIMIT, validate_probe_limit


class HvpnError(ValueError):
    """Only fixed messages, never raw configuration or exception strings."""


MAX_STORE_BYTES = 64 * 1024 * 1024
ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
# Unknown icons from other clients must not make the entire profile unreadable.
PROFILE_ICONS = frozenset((
    'home briefcase person family shield lock key globe wifi cloud '
    'server desktop phone terminal cpu sparkles game video music chat '
    'book code plane pin compass bolt star heart moon leaf'
).split())
SETTINGS = {'subscriptionRefreshMinutes': (5, 1440, 60), 'geoRefreshHours': (1, 168, 24),
            'pingIntervalSeconds': (10, 3600, 60), 'switchThresholdMs': (20, 5000, 200),
            'switchCooldownSeconds': (0, 3600, 120)}
BASE = 'https://github.com/runetfreedom/russia-v2ray-rules-dat/releases/latest/download/'
PUBLIC_PARAMETER_NAMES = frozenset({
    'type', 'security', 'encryption', 'headerType', 'serviceName', 'authority', 'fragment', 'mux',
    'muxConcurrency', 'concurrency', 'extra', 'packetEncoding', 'flow', 'sni', 'fp',
    'pbk', 'sid', 'spx', 'alpn', 'allowInsecure', 'insecure', 'host', 'path', 'mode',
    'x-durev-block', 'x-durev-prio', 'x-durev-sni-change', 'x-durev-type', 'x-durev-fixed',
})
# Categorical labels only. They do not configure transport or change routing.
DUREV_LABELS = {
    'x-durev-block': frozenset({'autoloca', 'bridge', 'regular', 'russian', 'torrent', 'warp', 'whitelist'}),
    'x-durev-type': frozenset({'common', 'bridge', 'luxhost', 'warp_common', 'ufo', 'mobile_bs', 'ycdn_common'}),
}
SUPPORT_REASONS = {
    'unsupported_parameters': 'В ссылке есть параметры, которые пока не поддерживаются.',
    'unsupported_transport': 'Транспорт этого сервера пока не поддерживается.',
    'unsupported_security': 'Режим защиты этого сервера пока не поддерживается.',
    'unsupported_encryption': 'Шифрование этого сервера пока не поддерживается.',
    'unsupported_header': 'Тип транспортного заголовка пока не поддерживается.',
    'external_dependency': 'Конфигурация требует внешних файлов, интерфейса или цепочки серверов.',
    'unsupported_protocol': 'Протокол этого сервера пока не поддерживается.',
    'invalid_parameters': 'Некорректные параметры сервера.',
}


# Restrict disclosure by both name and value. In particular, never return
# raw URI options, service paths, encryption keys or arbitrary provider text.
def display_parameter(name, value):
    if type(value) not in (str, int, bool):
        return None
    text = str(value)
    if text.isascii() and text.lower() in DUREV_LABELS.get(name, ()):
        return text
    if name in COMPATIBILITY_PARAMETERS | {'mux', 'muxConcurrency', 'allowInsecure', 'insecure', 'extra.scMaxConcurrentPosts'}:
        if re.fullmatch(r'-?[0-9]{1,4}(?:-[0-9]{1,4})?|true|false|on|off|yes|no', text, re.I):
            return text
    if name in {'type', 'x-durev-type', 'headerType', 'security', 'flow', 'mode', 'packetEncoding'}:
        if text.lower() in {'tcp','raw','udp','ws','http','httpupgrade','xhttp','grpc','quic','kcp','h2',
                           'splithttp','http2','tls','reality','none','auto','direct','proxy','block',
                           'vless','vmess','trojan','hysteria','xudp','packet','xtls-rprx-vision','stream-one',
                           'stream-up','packet-up','cdn','default','fixed','white','black','whitelist','blacklist'}:
            return text
    return None


def node_support(node):
    """Project only approved parameter names and safe scalar values."""
    result = {'supported': False, 'supportStatus': 'missing',
              'supportReason': 'Параметры подключения не загружены. Обнови подписку.',
              'unsupportedParameters': [], 'ignoredParameters': [], 'importWarnings': []}
    if not isinstance(node, dict):
        return result
    if node.get('unsupported'):
        names = node.get('unsupported_parameters', [])
        result.update(supportStatus='unsupported', supportReason=SUPPORT_REASONS.get(
            node.get('unsupported_reason') if isinstance(node.get('unsupported_reason'), str) else None,
            'Параметры сервера не поддерживаются. Обнови подписку для подробностей.'),
            unsupportedParameters=sorted({name for name in names if isinstance(name, str) and name in PUBLIC_PARAMETER_NAMES})
            if isinstance(names, list) else [])
    elif isinstance(node.get('outbound'), dict) and node['outbound']:
        result.update(supported=True, supportStatus='supported', supportReason='')
    compatibility = node.get('compatibility_parameters')
    if isinstance(compatibility, dict):
        result['ignoredParameters'] = sorted(set(compatibility) & COMPATIBILITY_PARAMETERS)
        if any(key.startswith('x-durev-') for key in result['ignoredParameters']):
            result['importWarnings'].append(COMPATIBILITY_WARNINGS['durev'])
        if 'concurrency' in result['ignoredParameters']:
            result['importWarnings'].append(COMPATIBILITY_WARNINGS['concurrency'])
    if node.get('xhttp_legacy_option') is True:
        result['importWarnings'].append(XHTTP_LEGACY_WARNING)
    fields = dict(node.get('parameter_values') or {}) if isinstance(node.get('parameter_values'), dict) else {}
    if isinstance(compatibility, dict):
        fields.update(compatibility)
    names = result['ignoredParameters'] + result['unsupportedParameters']
    if node.get('xhttp_legacy_option') is True:
        names.append('extra.scMaxConcurrentPosts')
    result['parameterValues'] = {name: display_parameter(name, fields.get(name)) for name in names}
    return result


def ident(value):
    if not isinstance(value, str) or not ID.fullmatch(value) or value in {'__proto__', 'prototype', 'constructor'}:
        raise HvpnError('Некорректный идентификатор')
    return value


def label(value, maximum=200):
    if not isinstance(value, str) or len(value) > maximum or any(ord(c) < 32 for c in value):
        raise HvpnError('Некорректное текстовое поле')
    return value.strip()


def login_name(value):
    username = label(value, 128)
    if '\x7f' in username:
        raise HvpnError('Некорректный логин')
    return username


def number(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise HvpnError('Число вне допустимого диапазона')
    return value


def mapping(value):
    if not isinstance(value, dict):
        raise HvpnError('Некорректная структура конфигурации')
    return value


def sequence(value, maximum):
    if not isinstance(value, list) or len(value) > maximum:
        raise HvpnError('Некорректный список или превышен допустимый размер')
    return value


def access_url(value):
    value = label(value, 2048)
    try:
        p = urlsplit(value)
        if p.scheme not in {'http', 'https'} or not p.hostname or p.username or p.password or any(c in value for c in '\\?#') or any(c.isspace() for c in value):
            raise ValueError
        if p.port is not None and not 1 <= p.port <= 65535:
            raise ValueError
        return value
    except ValueError:
        raise HvpnError('Нужен HTTP/HTTPS-адрес без логина, пароля и параметров запроса') from None


def server_metadata(server):
    server = mapping(server)
    result = {'id': ident(server.get('id')), 'name': label(server.get('name', 'Сервер')),
              'type': label(server.get('type', 'unknown'), 32),
              'priority': number(server.get('priority', 0), -999, 999), 'enabled': server.get('enabled') is not False}
    if server.get('sourceId'):
        result['sourceId'] = ident(server['sourceId'])
    if isinstance(server.get('sourceNames'), list):
        result['sourceNames'] = [label(x) for x in server['sourceNames'][:100]]
    return result


def default_state():
    return {'version': 2, 'schemaRevision': 3, 'profiles': [], 'geoCatalog': [],
            'settings': {**{key: bounds[2] for key, bounds in SETTINGS.items()},
                         'probeConcurrency': DEFAULT_PROBE_LIMIT, 'ipMode': 'auto'}}


def public_work_routes(metadata):
    """Expose routing facts only, never the imported config or credentials."""
    metadata = mapping(metadata)
    routes = [str(ipaddress.ip_network(value, strict=False))
              for value in sequence(metadata.get('route_cidrs', []), 16384)]
    servers = [str(ipaddress.ip_address(value))
               for value in sequence(metadata.get('dns_servers', []), 128)]
    domains = []
    for value in sequence(metadata.get('dns_domains', []), 1024):
        if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.-]{0,252}', value):
            raise HvpnError('Некорректные метаданные маршрутов OpenVPN')
        domains.append(value.lower().rstrip('.'))
    return {'routeCidrs': list(dict.fromkeys(routes)), 'dnsServers': list(dict.fromkeys(servers)),
            'dnsDomains': list(dict.fromkeys(domains))}


def work_route_metadata(metadata):
    value = public_work_routes(metadata)
    return dict(zip(('route_cidrs', 'dns_servers', 'dns_domains'),
                    (value['routeCidrs'], value['dnsServers'], value['dnsDomains'])))


def merge_work_rules(profile, metadata):
    facts = public_work_routes(metadata)
    # OpenVPN routes belong to the connection, never to a shared rule set.
    target = profile.get('customRouting', profile['routing'])
    rules = list(dict.fromkeys(target['proxy'] + facts['routeCidrs']
                               + ['domain_suffix:' + d for d in facts['dnsDomains']]))
    if len(rules) > 500:
        raise HvpnError('Импорт маршрутов превысит предел 500 правил профиля')
    target['proxy'] = rules


def routing_rule(raw, action, index, strict):
    text = label(raw, 512)
    prefix, separator, value = text.partition(':')
    if prefix in ('domain', 'full', 'domain_suffix') and separator:
        host = value
    else:
        host = text[2:] if text.startswith('*.') else text
    if text.endswith('/') and '/' not in host[:-1] and ':' not in host and re.search('[a-zA-Z_]', host):
        text, host = text[:-1], host[:-1]
    if not strict:
        return text
    group = {'proxy': 'Через профиль', 'ignore': 'Игнор', 'block': 'Блокировать'}[action]
    error = HvpnError(f'«{group}», строка {index}. Проверь домен, IP, подсеть или код геонабора.')
    if prefix in ('geoip', 'geosite') and separator:
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:@!-]{0,119}', value):
            raise error
        return text
    address = value if prefix == 'ip_cidr' and separator else text
    ip, slash, mask = address.partition('/')
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        name = host.removesuffix('.')
        if len(name) > 253 or re.fullmatch(r'[0-9.]+', name) or not all(
                re.fullmatch(r'(?!-)[a-zA-Z0-9_-]{1,63}(?<!-)', part) for part in name.split('.')):
            raise error from None
        return text
    if '%' in ip or getattr(addr, 'ipv4_mapped', None) is not None:
        raise error
    if slash and (not re.fullmatch(r'0|[1-9][0-9]{0,2}', mask) or int(mask) > addr.max_prefixlen):
        raise error
    if prefix == 'ip_cidr' and not slash:
        return f'{text}/{addr.max_prefixlen}'
    return text


def validate_routing(value, kind, geo_ids, strict=True):
    result = {'geo': {}}
    routing = mapping(value)
    geo = mapping(routing.get('geo', {}))
    for action in ('proxy', 'ignore', 'block'):
        rules = routing.get(action, [])
        if not isinstance(rules, list) or len(rules) > 500:
            raise HvpnError('В списке может быть до 500 правил')
        result[action] = list(dict.fromkeys(routing_rule(x, action, i, strict) for i, x in enumerate(rules, 1))) if kind != 'direct' or action == 'block' else []
        selected = geo.get(action, [])
        if not isinstance(selected, list) or len(selected) > 200 or any(not isinstance(x, str) or x not in geo_ids for x in selected):
            raise HvpnError('В правилах выбран неизвестный геонабор')
        result['geo'][action] = list(dict.fromkeys(selected)) if kind != 'direct' or action == 'block' else []
    return result


def custom_endpoint(value, kind):
    data = mapping(value)
    host = label(data.get('host', ''), 253).lower().rstrip('.')
    try:
        if '%' in host: raise ValueError()
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', part) for part in host.split('.')):
            raise HvpnError('Введи домен или IP сервера без порта и пути') from None
    port = number(data.get('port'), 1, 65535)
    key = label(data.get('key', ''), 64)
    out = {'host': host, 'port': port, 'key': key, 'all': data.get('all') is True}
    if kind == 'ssh':
        user = label(data.get('user', ''), 64)
        if not re.fullmatch(r'[A-Za-z0-9_.-]+', user):
            raise HvpnError('Проверь имя пользователя SSH')
        if not re.fullmatch(r'SHA256:[a-zA-Z0-9+/]{43}', key):
            raise HvpnError('Вставь отпечаток ключа SSH в формате SHA256')
        out['user'] = user
    else:
        if not re.fullmatch(r'[a-zA-Z0-9+/]{43}=', key) or base64.b64decode(key) == bytes(32):
            raise HvpnError('Вставь публичный ключ WireGuard с роутера')
        for field in ('ip', 'dns'):
            try:
                addr = ipaddress.ip_address(str(data.get(field, '')))
                if addr.is_unspecified or addr.is_multicast or addr.is_loopback: raise ValueError()
            except ValueError:
                raise HvpnError('Проверь внутренний IP клиента и DNS роутера') from None
            out[field] = str(addr)
    return out


def network_pattern(value):
    item = mapping(value)
    fields = ('name', 'ssid', 'mac', 'gateway', 'subnet', 'certificate')
    try:
        if set(item) - set(fields) - {'exclude'} or type(item.get('exclude', False)) is not bool:
            raise ValueError()
        if any(not isinstance(item.get(k, ''), str) or re.search(r'[\0\r\n]', item.get(k, '')) for k in fields):
            raise ValueError()
        name = item.get('name', '').strip()
        if not name or len(name) > 80 or len(item.get('ssid', '').encode()) > 32:
            raise ValueError()
        mac, pin = item.get('mac'), item.get('certificate')
        if mac and (not re.fullmatch('(?:[a-f0-9]{2}:){5}[a-f0-9]{2}', mac)
                    or int(mac[:2], 16) & 1 or mac == '00:00:00:00:00:00'):
            raise ValueError()
        if pin and not re.fullmatch('[a-f0-9]{64}', pin):
            raise ValueError()
        if item.get('gateway') or item.get('subnet'):
            ip, lan = ipaddress.IPv4Address(item.get('gateway', '')), ipaddress.IPv4Network(item.get('subnet', ''))
            if (ip not in lan or str(lan) != item['subnet'] or not 8 <= lan.prefixlen <= 30 or
                    not any(ip in ipaddress.IPv4Network(block) for block in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16'))):
                raise ValueError()
        pattern = {k: item[k] for k in fields[1:] if item.get(k)}
        if not pattern:
            raise ValueError()
        return dict(pattern, name=name)
    except ValueError:
        raise HvpnError('Проверь название и признаки знакомой сети.') from None


def profile_filters(p):
    old = p.get('networkRule', '')
    if old == '':
        return sequence(p.get('networkFilters', []), 128)
    parts = old.split('|') if isinstance(old, str) else []
    if (len(parts) != 4 or parts[0] not in ('away', 'home') or not all(parts)
            or p.get('networkFilters') or not re.fullmatch('[a-f0-9]{64}', parts[3])):
        raise HvpnError('Проверь условия подключения профиля.')
    return [dict(name='Сеть ' + parts[2], gateway=parts[1], subnet=parts[2],
                 certificate=parts[3], exclude=parts[0] == 'away')]


def validate_state(raw, *, strict=True):
    if not isinstance(raw, dict) or raw.get('version') != 2 or not isinstance(raw.get('profiles'), list) or len(raw['profiles']) > 40:
        raise HvpnError('Некорректное состояние профилей')
    result = default_state()
    networks = {}
    def remember(value):
        item = network_pattern(value)
        key = tuple((k, v) for k, v in item.items() if k != 'name')
        return networks.setdefault(key, item)
    for entry in sequence(raw.get('knownNetworks', []), 128):
        remember(entry)
    result['knownNetworks'] = list(networks.values())
    settings = mapping(raw.get('settings', {}))
    result['settings'] = {key: number(settings.get(key, default), low, high)
                          for key, (low, high, default) in SETTINGS.items()}
    try:
        result['settings']['ipMode'] = validate_ip_mode(settings.get('ipMode', 'auto'))
        result['settings']['probeConcurrency'] = validate_probe_limit(settings.get('probeConcurrency', DEFAULT_PROBE_LIMIT))
    except ValueError as error:
        raise HvpnError(str(error)) from None
    result['settings']['disableIPCheck'] = settings.get('disableIPCheck') is True
    geo_ids = set()
    for g in sequence(raw.get('geoCatalog', []), 200):
        g = mapping(g)
        gid, kind = ident(g.get('id')), g.get('kind')
        code = label(g.get('code'), 120)
        if kind not in {'geoip', 'geosite'} or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:@!-]{0,119}', code) or gid in geo_ids:
            raise HvpnError('Некорректный набор GeoIP/GeoSite')
        geo_ids.add(gid)
        source_url = access_url(g['sourceUrl']) if g.get('sourceUrl') else ''
        if source_url:
            from subscription_catalog import _validated_url
            try: _validated_url(source_url)
            except Exception: raise HvpnError('Источник GeoIP/GeoSite должен быть общедоступным HTTPS-адресом') from None
        result['geoCatalog'].append({'id': gid, 'kind': kind, 'code': code, 'name': label(g.get('name', code)),
                                     'sourceUrl': source_url})
    ids, config_ids = set(), set()
    for p in raw['profiles']:
        p = mapping(p)
        pid, kind = ident(p.get('id')), p.get('type')
        if pid in ids or kind not in {'subscription', 'openvpn', 'direct', 'bypass', 'ssh', 'wireguard'} or (kind == 'direct') != (pid == 'general'):
            raise HvpnError('Типы и идентификаторы профилей должны быть корректными и уникальными')
        ids.add(pid)
        if 'autoConnect' in p and type(p['autoConnect']) is not bool:
            raise HvpnError('Автоподключение профиля должно быть включено или выключено')
        profile = {'id': pid, 'name': 'Общий' if pid == 'general' else label(p.get('name', '')),
                   'icon': p['icon'] if isinstance(p.get('icon'), str) and p['icon'] in PROFILE_ICONS else '',
                   'type': kind, 'description': label(p.get('description', ''), 500), 'example': p.get('example') is True,
                   'autoConnect': p.get('autoConnect', False),
                   'username': login_name(p.get('username', '')) if kind == 'openvpn' else '',
                   'authMode': 'otp' if p.get('authMode') == 'otp' else 'password', 'configs': [], 'archive': [],
                   'accessChecks': []}
        filters = []
        for entry in profile_filters(p):
            network = remember(entry)
            if kind == 'direct' or network in filters or dict(network, exclude=True) in filters or len(networks) > 128:
                raise HvpnError('Проверь условия подключения профиля.')
            filters.append(dict(network, exclude=True) if entry.get('exclude') else network)
        if filters:
            profile['networkFilters'] = filters
            result['knownNetworks'] = list(networks.values())
        policy = p.get('protocolPolicy', '')
        if policy and kind == 'subscription':
            if not isinstance(policy, str) or len(policy)>512 or not re.fullmatch(r'(auto|only:[a-z0-9]+|priority:[a-z0-9]+(?:[,;][a-z0-9]+)*)', policy):
                raise HvpnError('Проверь список протоколов.')
            profile['protocolPolicy'] = policy
        if kind in ('ssh', 'wireguard'):
            profile['custom'] = custom_endpoint(p.get('custom'), kind)
        if p.get('customSourceId') and kind in library.CUSTOM:
            profile['customSourceId'] = ident(p['customSourceId'])
        profile['routing'] = validate_routing(p.get('routing', {}), kind, geo_ids, strict)
        source = p.get('routingProfileId', '')
        if source != '':
            if not ident(source).startswith('route-') or 'customRouting' not in p:
                raise HvpnError('Проверь выбранный профиль маршрутизации')
            profile['routingProfileId'] = source
            profile['customRouting'] = validate_routing(p['customRouting'], kind, geo_ids, strict)
        configurations = sequence(p.get('configs', []), 100)
        for c in configurations if kind in ('subscription', 'openvpn') else []:
            c = mapping(c)
            cid = ident(c.get('id'))
            if cid in config_ids:
                raise HvpnError('Идентификаторы конфигураций должны быть уникальными')
            config_ids.add(cid)
            servers = c.get('servers', [])
            if not isinstance(servers, list) or len(servers) > 2000:
                raise HvpnError('В конфигурации может быть до 2000 серверов')
            profile['configs'].append({'id': cid, 'name': label(c.get('name', 'Конфигурация')),
                'kind': 'file' if kind == 'openvpn' else c['kind'] if c.get('kind') in ('vless', 'static') else 'url', 'filename': label(c.get('filename', ''), 255),
                'sourceLabel': label(c.get('sourceLabel', ''), 253),
                'enabled': c.get('enabled') is not False, 'servers': [server_metadata(x) for x in servers] if kind == 'subscription' else []})
            if c.get('sourceId'):
                profile['configs'][-1]['sourceId'] = ident(c['sourceId'])
            if kind == 'subscription':
                profile['configs'][-1]['filters'] = library.filters(c.get('filters', []))
            server_ids = [s['id'] for s in profile['configs'][-1]['servers']]
            if len(set(server_ids)) != len(server_ids):
                raise HvpnError('Серверы в конфигурации не должны повторяться')
        archive = p.get('archive', [])
        if not isinstance(archive, list) or len(archive) > 200000:
            raise HvpnError('Архив слишком велик')
        profile['archive'] = [server_metadata(x) for x in archive] if kind == 'subscription' else []
        archive_ids = [s['id'] for s in profile['archive']]
        if len(set(archive_ids)) != len(archive_ids):
            raise HvpnError('Серверы в архиве не должны повторяться')
        seen_checks, seen_urls = set(), set()
        for c in sequence(p.get('accessChecks', []), 50):
            c = mapping(c)
            cid, url = ident(c.get('id')), access_url(c.get('url'))
            if cid in seen_checks or url in seen_urls:
                raise HvpnError('Проверки доступа не должны повторяться')
            seen_checks.add(cid); seen_urls.add(url)
            item = {'id': cid, 'url': url}
            mode, service = c.get('mode', 'required'), c.get('service', '')
            if mode not in ('required', 'preferred', 'diagnostic') or not isinstance(service, str) or (service and not re.fullmatch('[a-z][a-z0-9-]{0,31}', service)):
                raise HvpnError('Некорректные параметры проверки')
            if mode != 'required':
                item['mode'] = mode
            if service:
                item['service'] = service
            profile['accessChecks'].append(item)
        result['profiles'].append(profile)
    if not result['profiles'] or result['profiles'][-1]['id'] != 'general':
        raise HvpnError('«Общий» должен быть последним профилем')
    return result


def _shared_parse(content):
    # The path is supplied by the daemon, never by a source or a UI field.
    import subprocess
    parser = os.environ.get('HVPN_PARSER')
    if not parser:
        return None
    try:
        ans = subprocess.run([parser, 'parse-source'], input=content.encode(), capture_output=True, timeout=20, check=True)
        return json.loads(ans.stdout)
    except (ValueError, OSError, subprocess.SubprocessError):
        raise HvpnError('Формат источника или параметры сервера не поддерживаются.') from None


def _shared_node(row):
    ident = 'server_' + row['ID']
    return dict(id=ident, legacy_id=ident, type=row['Family'], name=row['Name'],
                outbound=row['Outbound'], additional_outbounds=row.get('Extra') or [],
                compatibility_parameters=row.get('Parameters') or {})


def _xray_node(entry, meta):
    outbound = {key: copy.deepcopy(entry[key]) for key in ('protocol', 'settings', 'streamSettings', 'mux') if key in entry}
    if outbound.get('protocol') in REMOTE_FAMILIES:
        if set(entry) - {'protocol','settings','tag'}:
            raise HvpnError('Недопустимые параметры прокси.')
        _validate_endpoint(outbound)
        return {**meta, 'outbound': outbound, 'additional_outbounds': []}
    if outbound.get('protocol') not in {'vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria'}:
        return {**meta, 'unsupported': True, 'unsupported_reason': 'unsupported_protocol'}
    if entry.get('proxySettings') or entry.get('sendThrough'):
        return {**meta, 'unsupported': True, 'unsupported_reason': 'external_dependency'}
    def guard(value):
        if isinstance(value, dict):
            for k, v in value.items():
                if k.lower().endswith(('file', 'filepath')) or k in {'dialerProxy', 'proxySettings', 'interface'}:
                    return False
                if not guard(v): return False
        elif isinstance(value, list):
            for v in value:
                if not guard(v): return False
        return True
    if not guard(outbound):
        return {**meta, 'unsupported': True, 'unsupported_reason': 'external_dependency'}
    _validate_endpoint(outbound)
    return {**meta, 'outbound': outbound, 'additional_outbounds': []}


REMOTE_FAMILIES = {'cstp','naive','trusttunnel','tuic4','hy1','tuic5', 'anytls', 'socks5', 'http', 'https'}


def _validate_endpoint(outbound):
    if outbound.get('protocol') in REMOTE_FAMILIES:
        # The private importer and Go driver both validate the complete endpoint.
        # Avoid spawning a new service process per node on catalogue reads.
        remote = mapping(outbound.get('settings'))
        if (set(remote) - {'address','port','sni','alpn','user','password','upMbps','downMbps'}
                or not isinstance(remote.get('address'),str) or not remote['address']
                or type(remote.get('port')) is not int or not 1 <= remote['port'] <= 65535):
            raise HvpnError('Не удалось проверить параметры прокси.')
        return
    settings = mapping(outbound.get('settings'))
    protocol = outbound.get('protocol')
    endpoints = settings.get('vnext') if protocol in {'vless', 'vmess'} else settings.get('servers')
    if protocol == 'hysteria':
        endpoints = [settings]
    for endpoint in sequence(endpoints, 100):
        endpoint = mapping(endpoint)
        host = label(endpoint.get('address'), 253)
        if not host or any(c.isspace() for c in host) or any(c in host for c in '/\\?#@'):
            raise HvpnError('Некорректный адрес сервера')
        number(endpoint.get('port'), 1, 65535)
        if protocol in {'vless', 'vmess'}:
            users = sequence(endpoint.get('users'), 100)
            if not users: raise HvpnError('Отсутствует авторизация сервера')
            for user in users:
                user = mapping(user)
                try: uuid.UUID(user.get('id'))
                except (ValueError, TypeError, AttributeError):
                    raise HvpnError('Некорректные параметры авторизации сервера') from None
        elif protocol == 'hysteria':
            _validate_hysteria2(outbound)
        elif not label(endpoint.get('password'), 4096):
            raise HvpnError('Отсутствует авторизация сервера')
    if not endpoints:
        raise HvpnError('В конфигурации нет адреса сервера')
    stream = mapping(outbound.get('streamSettings', {}))
    mapping(stream.get('tlsSettings', {}))
    mapping(stream.get('realitySettings', {}))


def _validate_hysteria2(outbound):
    # Match the supported Xray v2 client shape, including on archive import.
    settings = outbound['settings']
    stream = mapping(outbound.get('streamSettings'))
    hy = mapping(stream.get('hysteriaSettings'))
    tls = mapping(stream.get('tlsSettings'))
    if (len(settings) != 3 or settings.get('version') != 2 or 'mux' in outbound
            or stream.get('network') != 'hysteria' or stream.get('security') != 'tls'
            or stream.keys() - {'network', 'security', 'hysteriaSettings', 'tlsSettings', 'finalmask'}
            or len(hy) != 2 or hy.get('version') != 2 or not isinstance(hy.get('auth'), str)
            or len(hy['auth'].encode()) > 4096
            or tls.keys() - {'serverName', 'alpn', 'pinnedPeerCertSha256', 'allowInsecure'}
            or tls.get('allowInsecure', False) is not False or tls.get('alpn', ['h3']) != ['h3']
            or not re.fullmatch(r'[^ /\\@?#\s]{1,253}', label(tls.get('serverName'), 253))):
        raise HvpnError('Проверь параметры Hysteria2 и TLS.')
    if 'pinnedPeerCertSha256' in tls and not re.fullmatch(
            r'[a-fA-F0-9]{64}', label(tls['pinnedPeerCertSha256']).replace(':', '')):
        raise HvpnError('Проверь отпечаток сертификата Hysteria2.')
    if 'finalmask' in stream:
        mask = mapping(stream['finalmask'])
        layers = sequence(mask.get('udp'), 1)
        layer = mapping(layers[0]) if layers else {}
        options = mapping(layer.get('settings'))
        if (len(mask) != 1 or len(layer) != 2 or layer.get('type') != 'salamander'
                or len(options) != 1 or not 1 <= len(label(options.get('password'), 4096).encode()) <= 4096):
            raise HvpnError('Проверь параметры Salamander.')


def _hysteria2_node(uri, meta, values):
    u = urlsplit(uri)
    if (u.path not in ('', '/') or u.netloc.endswith(':') or u.port == 0
            or any(len(v) != 1 for v in values.values())
            or values.keys() - {'sni','alpn','insecure','allowInsecure','obfs','obfs-password','pinSHA256'}):
        return _unsupported(meta, uri.partition('#')[0], 'unsupported_parameters')
    q = {k:v[0] for k,v in values.items()}
    if any(q.get(k,'0').lower() not in ('false','0') for k in ('insecure','allowInsecure')):
        return _unsupported(meta, uri.partition('#')[0], 'unsupported_security')
    auth = unquote(u.username or '')
    if u.password is not None:
        auth += ':' + unquote(u.password)
    sni = q.get('sni') or u.hostname
    if ':' in sni:
        ipaddress.IPv6Address(sni)
    tls = dict(serverName=sni, alpn=[q.get('alpn','h3')])
    if 'pinSHA256' in q:
        tls['pinnedPeerCertSha256'] = q['pinSHA256'].replace(':','').lower()
    stream = dict(network='hysteria', security='tls', tlsSettings=tls, hysteriaSettings=dict(version=2, auth=auth))
    if 'obfs' in q or 'obfs-password' in q:
        if q.get('obfs') != 'salamander' or not q.get('obfs-password'):
            return _unsupported(meta, uri.partition('#')[0], 'unsupported_parameters')
        stream['finalmask'] = dict(udp=[dict(type='salamander', settings=dict(password=q['obfs-password']))])
    outbound = dict(protocol='hysteria', settings=dict(version=2, address=u.hostname, port=u.port or 443),
                    streamSettings=stream)
    try:
        _validate_endpoint(outbound)
    except HvpnError:
        return _unsupported(meta, uri.partition('#')[0], 'invalid_parameters')
    return dict(meta, outbound=outbound, additional_outbounds=[])


def _unsupported(meta, source, reason='unsupported_protocol', parameters=()):
    fields = {}
    if parameters and '?' in source:
        query = parse_qs(urlsplit(source).query, keep_blank_values=True, max_num_fields=200)
        fields = {k: display_parameter(k, query[k][0]) for k in parameters if k in PUBLIC_PARAMETER_NAMES and k in query}
        for k in COMPATIBILITY_PARAMETERS.intersection(query):
            fields[k] = display_parameter(k, query[k][0])
    return {**meta, 'unsupported': True, 'parameter_values': fields,
            'unsupported_reason': reason,
            'unsupported_parameters': sorted({k for k in parameters if k in PUBLIC_PARAMETER_NAMES} | fields.keys()),
            'source_fingerprint': hashlib.sha256(source.encode()).hexdigest()}


def _uri_node(uri):
    meta = _uri_row(uri)
    if meta is None:
        return None
    scheme = uri.partition(':')[0].lower()
    if scheme != 'vmess':
        # Unknown options and credentials must not leak through display labels.
        # Fixed VLESS protocol names such as xhttp+reality are safe to show.
        values = parse_qs(urlsplit(uri).query, keep_blank_values=True, max_num_fields=200)
        meta['name'] = _safe_name(meta['name'], _query_private_values(values, scheme), meta['type'])
    if scheme == 'vless':
        q = parse_qs(urlsplit(uri).query, keep_blank_values=True, max_num_fields=200)
        for key, allowed, reason in (
                ('type', VLESS_TRANSPORTS, 'unsupported_transport'),
                ('security', {'tls', 'reality', 'none'}, 'unsupported_security'),
                ('headerType', {'none'}, 'unsupported_header')):
            default = 'tcp' if key == 'type' else 'none'
            value = q.get(key, [default])[0]
            if key == 'headerType' and value == '': value = 'none'
            if (value.lower() if key in {'type', 'security'} else value) not in allowed:
                return _unsupported(meta, uri.split('#', 1)[0], reason, [key])
        if not supported_vless_encryption(q.get('encryption', ['none'])[0]):
            return _unsupported(meta, uri.split('#', 1)[0], 'unsupported_encryption', ['encryption'])
        private = parse_vless(uri)
        if private.get('unmapped_parameters'):
            return _unsupported(meta, uri.split('#', 1)[0], 'unsupported_parameters', private['unmapped_parameters'])
        node = {**meta, **{k: private[k] for k in ('outbound', 'additional_outbounds')}}
        if private.get('compatibility_parameters'):
            node['compatibility_parameters'] = private['compatibility_parameters']
        if XHTTP_LEGACY_WARNING in private.get('warnings', []):
            node['xhttp_legacy_option'] = True
            extra = json.loads(q['extra'][0])
            field = 'extra.scMaxConcurrentPosts'
            node['parameter_values'] = {field: display_parameter(field, extra.get('scMaxConcurrentPosts'))}
    elif scheme in ('hy2', 'hysteria2'):
        node = _hysteria2_node(uri, meta, values)
        if node.get('unsupported'):
            return node
    elif scheme == 'vmess':
        x = json.loads(_decode_base64(uri[8:].split('#', 1)[0]))
        network = x.get('net', 'tcp')
        if network not in {'tcp', 'ws'}:
            return _unsupported(meta, uri.split('#', 1)[0], 'unsupported_transport', ['type'])
        if x.get('type', 'none') not in {'', 'none'} or x.get('tls', '') not in {'', 'none', 'tls'}:
            return _unsupported(meta, uri.split('#', 1)[0], 'unsupported_parameters')
        stream = {'network': network, 'security': 'tls' if x.get('tls') == 'tls' else 'none'}
        if stream['security'] == 'tls': stream['tlsSettings'] = {'serverName': x.get('sni') or x.get('host') or x['add']}
        if network == 'ws': stream['wsSettings'] = {'path': x.get('path') or '/', 'headers': {'Host': x.get('host') or x['add']}}
        node = {**meta, 'outbound': {'protocol': 'vmess', 'settings': {'vnext': [{'address': x['add'], 'port': int(x['port']),
                'users': [{'id': x['id'], 'alterId': int(x.get('aid', 0)), 'security': x.get('scy', 'auto')}]}]}, 'streamSettings': stream}, 'additional_outbounds': []}
    elif scheme == 'trojan':
        u = urlsplit(uri); q = parse_qs(u.query, max_num_fields=200)
        network = q.get('type', ['tcp'])[0]
        if (network not in {'tcp', 'ws'} or q.get('security', ['tls'])[0] != 'tls' or
                set(q) - {'type', 'security', 'sni', 'path', 'host', 'fp', 'alpn', 'allowInsecure'}):
            return _unsupported(meta, uri.split('#', 1)[0], 'unsupported_parameters', set(q) - {'type', 'security', 'sni', 'path', 'host', 'fp', 'alpn', 'allowInsecure'})
        stream = {'network': network, 'security': 'tls', 'tlsSettings': {'serverName': q.get('sni', [u.hostname])[0]}}
        if q.get('fp'): stream['tlsSettings']['fingerprint'] = q['fp'][0]
        if q.get('alpn'): stream['tlsSettings']['alpn'] = q['alpn'][0].split(',')
        if q.get('allowInsecure', ['false'])[0].lower() not in {'0', 'false', '1', 'true'}:
            raise HvpnError('Некорректные параметры TLS')
        if q.get('allowInsecure', ['false'])[0].lower() in {'1', 'true'}:
            stream['tlsSettings']['allowInsecure'] = True
        if network == 'ws': stream['wsSettings'] = {'path': q.get('path', ['/'])[0], 'headers': {'Host': q.get('host', [u.hostname])[0]}}
        node = {**meta, 'outbound': {'protocol': 'trojan', 'settings': {'servers': [{'address': u.hostname, 'port': u.port,
                'password': unquote(u.username or '')}]}, 'streamSettings': stream}, 'additional_outbounds': []}
    elif scheme in {'ss', 'shadowsocks'}:
        content = uri.split('://', 1)[1].split('#', 1)[0]
        if '?' in content: return _unsupported(meta, uri.split('#', 1)[0], 'unsupported_parameters')
        if '@' not in content: content = _decode_base64(content.split('?', 1)[0])
        u = urlsplit('ss://' + content)
        if u.query: return _unsupported(meta, uri.split('#', 1)[0], 'unsupported_parameters')
        info = u.netloc.rsplit('@', 1)[0]
        if ':' not in info: info = _decode_base64(info)
        method, _, password = unquote(info).partition(':')
        node = {**meta, 'outbound': {'protocol': 'shadowsocks', 'settings': {'servers': [{'address': u.hostname,
                'port': u.port, 'method': method, 'password': password}]}}, 'additional_outbounds': []}
    else:
        return _unsupported(meta, uri.split('#', 1)[0])
    _validate_endpoint(node['outbound'])
    # Exact identity of this URI under the old unsupported importer. Allows a
    # parser upgrade to preserve +/- and toggles, without matching by name/IP.
    old = {'outbound': None, 'additional': None, 'legacy': meta['id'],
           'source_fingerprint': hashlib.sha256(uri.split('#', 1)[0].encode()).hexdigest()}
    node['previous_unsupported_id'] = 'server_' + hashlib.sha256(json.dumps(old, sort_keys=True, separators=(',', ':')).encode()).hexdigest()[:32]
    return node


class ParsedNodes(dict):
    report = None

    def preview(self):
        import hashlib
        # Only a revision and the fixed, non-sensitive report cross the bridge.
        fingerprint = hashlib.sha256(json.dumps([sorted(self), self.report], sort_keys=True).encode()).hexdigest()
        return dict(report=self.report, fingerprint=fingerprint, available=len(self))

    def check_revision(self, data, previous=()):
        if not self.report:
            return
        reviewed = data.get('fingerprint')
        if reviewed and reviewed != self.preview()['fingerprint']:
            raise HvpnError('Список серверов изменился. Проверь источник ещё раз.')
        if not reviewed and self.report.get('Skipped') and set(previous).difference(self):
            raise HvpnError('В ответе есть ошибки и исчезли серверы. Сохранена предыдущая версия. Проверь подписку вручную.')


def parse_private_nodes(body):
    try:
        if not isinstance(body, bytes) or len(body) > 2 * 1024 * 1024: raise ValueError
        if body.startswith(b'\x1f\x8b'):
            with gzip.GzipFile(fileobj=io.BytesIO(body)) as z: body = z.read(2 * 1024 * 1024 + 1)
            if len(body) > 2 * 1024 * 1024: raise ValueError
        content = body.decode('utf-8-sig').strip()
        if os.environ.get('HVPN_PARSER') and (content.startswith('proxies:') or '\nproxies:' in content or '://' in content or content.startswith(('[','{')) or ':' not in content):
            normalized = _shared_parse(content)
            if not normalized or not normalized.get('Items'):
                raise ValueError
            items = ParsedNodes()
            items.report = normalized["Report"]
            for row in normalized['Items']:
                node = _shared_node(row)
                items[node['id']] = node
            return items
        if not content.startswith(('{', '[')) and '://' not in content: content = _decode_base64(content).strip()
        nodes = []
        if content.startswith(('{', '[')):
            def visit(document, inherited_name=None):
                if isinstance(document, list):
                    for x in document: visit(x)
                elif isinstance(document, dict) and 'outbounds' in document:
                    for x in sequence(document['outbounds'], 2000):
                        visit(x, document.get('remarks') or document.get('name'))
                elif isinstance(document, dict):
                    document = copy.deepcopy(document)
                    if inherited_name: document.setdefault('remarks', inherited_name)
                    protocol = document.get('protocol')
                    if protocol == 'hysteria' and mapping(document.get('settings')).get('version') == 2:
                        nodes.append(_xray_node(document, _json_rows(document)[0]))
                    elif protocol in {'vless', 'vmess', 'trojan', 'shadowsocks'}:
                        settings = mapping(document.get('settings'))
                        field = 'vnext' if protocol in {'vless', 'vmess'} else 'servers'
                        for endpoint in sequence(settings.get(field), 2000):
                            endpoint = mapping(endpoint)
                            users = sequence(endpoint.get('users'), 2000) if field == 'vnext' else [None]
                            for user in users:
                                single = copy.deepcopy(document)
                                selected_endpoint = copy.deepcopy(endpoint)
                                if user is not None: selected_endpoint['users'] = [mapping(user)]
                                single['settings'][field] = [selected_endpoint]
                                meta = _json_rows(single)[0]
                                node = _xray_node(single, meta)
                                if node.get('unsupported'):
                                    node = _unsupported(meta, json.dumps(single, sort_keys=True, separators=(',', ':')),
                                                        node.get('unsupported_reason', 'unsupported_protocol'))
                                nodes.append(node)
                                if len(nodes) > 2000: raise ValueError
                    else:
                        for meta in _json_rows(document):
                            nodes.append(_unsupported(meta, json.dumps(document, sort_keys=True, separators=(',', ':'))))
                else:
                    raise ValueError
            visit(json.loads(content))
        else:
            lines = content.splitlines()
            if len(lines) > 2000: raise ValueError
            nodes = [node for line in lines if line.strip() and not line.lstrip().startswith('#') and (node := _uri_node(line.strip())) is not None]
        if not nodes or len(nodes) > 2000: raise ValueError
        result = {}
        for node in nodes:
            node['legacy_id'] = node['id']
            # Include transport and credentials in immutable connection identity.
            material = {'outbound': node.get('outbound'), 'additional': node.get('additional_outbounds'),
                        'legacy': node['id'], 'source_fingerprint': node.get('source_fingerprint')}
            if node.get('compatibility_parameters'):
                material['compatibility'] = node['compatibility_parameters']
            digest = hashlib.sha256(json.dumps(material, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            node['id'] = 'server_' + digest[:32]
            node['version_id'] = digest
            if node.get('outbound'): node['outbound']['tag'] = node['id']
            result[node['id']] = node
        return result
    except Exception:
        raise HvpnError('Не удалось прочитать параметры подписки; предыдущая версия сохранена') from None


def single_vless(value):
    return parsed_vless(value)[0]


def parsed_vless(value):
    """Validate one private URI locally, never fetching it or echoing its values."""
    if not isinstance(value, str):
        raise HvpnError('Вставь один VLESS-ключ, начинающийся с vless://')
    value = value.strip()
    if (len(value) > 8192 or not value.lower().startswith('vless://') or value.lower().count('vless://') != 1
            or any(ord(c) < 32 or ord(c) == 127 for c in value)
            or any(c.isspace() for c in value.split('#', 1)[0])):
        raise HvpnError('Вставь один корректный VLESS-ключ без переносов строк')
    try:
        nodes = parse_private_nodes(value.encode('utf-8'))
    except HvpnError:
        raise HvpnError('Не удалось прочитать VLESS-ключ. Проверь адрес, порт, UUID и параметры.') from None
    if len(nodes) != 1:
        raise HvpnError('Можно добавить только один VLESS-ключ за раз')
    node = next(iter(nodes.values()))
    if node.get('unsupported'):
        diagnostic = node_support(node)
        names = diagnostic['unsupportedParameters']
        suffix = ' Параметры: ' + ', '.join(names) + '.' if names else ''
        raise HvpnError(diagnostic['supportReason'] + suffix)
    return value, nodes


def parse_server_keys(value, kind, skip_invalid=False):
    """One local source, with one validated private node per distinct server."""
    if kind not in ('vless', 'hysteria2') or not isinstance(value, str) or len(value) > 1_000_000:
        raise HvpnError('Вставь до 100 ссылок одного протокола.')
    links = [(i, s.strip()) for i, s in enumerate(re.split(r'\r\n?|\n', value), 1) if s.strip()]
    if not 1 <= len(links) <= 100:
        raise HvpnError('Вставь от 1 до 100 ссылок, по одной на строку.')
    rows, invalid = {}, []
    first = None
    for i, raw in links:
        try:
            if kind == 'vless':
                _, parsed = parsed_vless(raw)
            else:
                if (len(raw) > 8192 or not raw.lower().startswith(('hy2://', 'hysteria2://'))
                        or raw.count('://') != 1 or any(c.isspace() for c in raw.partition('#')[0])):
                    raise HvpnError('Нужна ссылка hy2:// или hysteria2://.')
                parsed = parse_private_nodes(raw.encode('utf-8'))
                if len(parsed) != 1 or next(iter(parsed.values())).get('unsupported'):
                    raise HvpnError('Проверь Hysteria2, порт, TLS и параметры ссылки.')
        except HvpnError:
            if len(links) == 1:
                raise
            invalid.append(str(i))
            continue
        first = first or raw
        sid, node = next(iter(parsed.items()))
        if sid not in rows:
            if not raw.partition('#')[2].strip() and len(links) > 1:
                node['name'] = f"{node['type']} {len(rows) + 1}"
            rows[sid] = node
    if invalid and (not skip_invalid or not rows):
        raise HvpnError('Ничего не добавлено. Проверь строки ' + ', '.join(invalid) + '.')
    # Only a single VLESS key can use the replaceable URI slot.
    return (first if kind == 'vless' and len(rows) == 1 else None), rows


import source_library as library


class HvpnStore:
    def __init__(self, directory, *, readonly=False):
        self.directory = Path(directory).resolve()
        self.readonly = readonly
        if not readonly:
            self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.directory, 0o700)
        self.lock = threading.RLock()
        self.state = default_state(); self.initialized = False; self.revision = 0
        self.sources = {}; self.nodes = {}; self.imports = {}; self.customKeys = {}; self.library = {}
        path = self.directory / 'store.json'
        legacy = self.directory / 'state.json'
        if path.exists() or legacy.exists():
            try:
                saved = mapping(json.loads(_read_regular(path if path.exists() else legacy, MAX_STORE_BYTES)))
                private = saved if path.exists() else mapping(json.loads(_read_regular(self.directory / 'private.json', 64 * 1024 * 1024)))
                self.state = validate_state(saved['state'], strict=False); self.revision = number(saved['revision'], 0, 2**63 - 1)
                self.sources = mapping(private['sources']); self.nodes = mapping(private['nodes']); self.imports = mapping(private['imports'])
                self.customKeys = mapping(private.get('customKeys', {}))
                self.library = mapping(private.get('library', {}))
                for alias, original in mapping(private.get('sourceAliases', {})).items():
                    self.sources[ident(alias)] = self.sources[ident(original)]
                for profile in self.state['profiles']:
                    if profile['type'] in ('ssh', 'wireguard') and len(base64.b64decode(self.customKeys[profile['id']], validate=True)) != 32:
                        raise ValueError()
                from subscription_catalog import _validated_url
                for cid, url in self.sources.items():
                    ident(cid)
                    config = next((c for p in self.state['profiles'] for c in p['configs'] if c['id'] == cid), None)
                    if config and config['kind'] == 'vless': single_vless(url)
                    else: _validated_url(url)
                for sid, node in self.nodes.items():
                    ident(sid); mapping(node)
                    if node.get('id') != sid: raise ValueError
                    server_metadata(node)
                    if not node.get('unsupported'):
                        _validate_endpoint(mapping(node.get('outbound')))
                for cid, bundle in self.imports.items():
                    ident(cid); mapping(bundle)
                    reference = Path(bundle.get('folder', ''))
                    # Persist paths relative to the private store. Older stores
                    # used absolute paths; accept their local bundle name after
                    # copying ~/.hvpn to a different user's home, never the old
                    # external file itself.
                    if reference.is_absolute():
                        if reference.parent != self.directory and reference.parent.name != self.directory.name:
                            raise ValueError
                        reference = Path(reference.name)
                    if len(reference.parts) != 1 or not re.fullmatch(r'bundle-[a-f0-9]{24}', reference.name):
                        raise ValueError
                    folder = self.directory / reference
                    if folder.resolve() != folder or bundle.get('selected_file') != 'profile.ovpn':
                        raise ValueError
                    bundle['folder'] = str(folder)
                    # Migrate only our immutable imported snapshot. Never read
                    # the original Desktop file or repeatedly import on polls.
                    if 'route_metadata' not in bundle:
                        try:
                            bundle['route_metadata'] = work_route_metadata(json.loads(_read_regular(folder / 'manifest.json', 2 * 1024 * 1024)))
                        except (OSError, ValueError, TypeError, EngineError, HvpnError):
                            bundle['route_metadata_error'] = True
                    elif bundle.get('route_metadata') is not None:
                        bundle['route_metadata'] = work_route_metadata(bundle['route_metadata'])
                    if not bundle.get('file_rules_imported') and bundle.get('route_metadata') is not None:
                        profile = next((p for p in self.state['profiles'] if p['type'] == 'openvpn'
                                        and any(c['id'] == cid for c in p['configs'])), None)
                        if profile:
                            merge_work_rules(profile, bundle['route_metadata'])
                            bundle['file_rules_imported'] = True
                library.sync(self)
                self.initialized = True
            except Exception:
                raise HvpnError('Не удалось прочитать сохранённое состояние Hvpn; файлы оставлены без изменений') from None
        self._committed = self._snapshot()

    def _snapshot(self):
        return copy.deepcopy({'state': self.state, 'revision': self.revision, 'initialized': self.initialized,
                              'sources': self.sources, 'nodes': self.nodes, 'imports': self.imports, 'customKeys': self.customKeys, 'library': self.library})

    def save(self):
        if self.readonly:
            raise HvpnError("Каталог доступен только для чтения")
        # One atomic replacement commits metadata and secret versions together;
        # a crash cannot pair new metadata with an older private catalogue.
        try:
            library.sync(self)
            snapshot = self._snapshot()
            stored = copy.deepcopy({key: value for key, value in snapshot.items() if key != 'initialized'})
            library.pack(stored)
            for bundle in stored['imports'].values():
                folder = Path(bundle['folder'])
                if folder.is_absolute() and folder.parent == self.directory:
                    bundle['folder'] = folder.name
            private_json(self.directory / 'store.json', stored, max_bytes=MAX_STORE_BYTES)
        except (OSError, ValueError, TypeError):
            for key, value in copy.deepcopy(self._committed).items():
                setattr(self, key, value)
            raise HvpnError('Не удалось сохранить состояние; предыдущая версия сохранена') from None
        self._committed = snapshot

    def profile(self, pid):
        return next((p for p in self.state['profiles'] if p['id'] == pid), None)

    def config(self, pid, cid):
        p = self.profile(pid)
        c = next((c for c in p['configs'] if c['id'] == cid), None) if p else None
        if not c: raise HvpnError('Конфигурация не найдена')
        return p, c

    def copy_profile(self, pid, new_id, name, revision):
        """Duplicate the saved configuration without exposing private inputs to the panel."""
        with self.lock:
            if type(revision) is not int or revision != self.revision:
                raise HvpnError('revision_conflict')
            original = self.profile(ident(pid))
            if not original or original['type'] == 'direct':
                raise HvpnError('Выбери профиль подключения')
            if self.profile(ident(new_id)) or new_id in self.customKeys:
                raise HvpnError('Идентификатор профиля уже занят')
            name = label(name, 80)
            profiles = self.state['profiles']
            if len(profiles) >= 40:
                raise HvpnError('Можно создать до 40 профилей.')
            if not name or any(p['name'].casefold() == name.casefold() for p in profiles):
                raise HvpnError('Укажи новое название профиля.')

            clone = copy.deepcopy(original)
            clone.update(id=new_id, name=name, autoConnect=False, example=False)
            # routing is the effective snapshot. Leave the original's shared
            # binding and its previous custom draft exclusively on the original.
            clone.pop('routingProfileId', None)
            clone.pop('customRouting', None)
            for check in clone['accessChecks']:
                check['id'] = 'site-' + uuid.uuid4().hex
            sources, imports = {}, {}
            for config in clone['configs']:
                old = config['id']
                cid = config['id'] = 'config-' + uuid.uuid4().hex
                if old in self.sources:
                    sources[cid] = self.sources[old]
                if old in self.imports:
                    imports[cid] = copy.deepcopy(self.imports[old])
            updated = profiles.copy()
            updated.insert(profiles.index(original) + 1, clone)
            state = validate_state({**self.state, 'profiles': updated})
            created = []
            try:
                for ref in imports.values():
                    folder = Path(ref['folder'])
                    if folder.parent != self.directory or folder.resolve() != folder:
                        raise HvpnError('Некорректный каталог OpenVPN')
                    target = self.directory / ('bundle-' + os.urandom(12).hex())
                    target.mkdir(mode=0o700)
                    created.append(target)
                    private_write(target / 'profile.ovpn', _read_regular(folder / 'profile.ovpn', 2 << 20))
                    for path in folder.iterdir():
                        if re.fullmatch(r'manifest\.json|credential-\d+\.bin', path.name):
                            private_write(target / path.name, _read_regular(path, 8 << 20))
                    ref['folder'] = str(target)
                if original['type'] in ('ssh', 'wireguard'):
                    self.customKeys[new_id] = self.customKeys[pid]
                self.sources.update(sources)
                self.imports.update(imports)
                self.state = state
                self.revision += 1
                self.initialized = True
                self.save()
            except Exception as error:
                for folder in created:
                    shutil.rmtree(folder, ignore_errors=True)
                if isinstance(error, HvpnError):
                    raise
                raise HvpnError('Не удалось скопировать файлы профиля.') from None

    def replace_state(self, state, revision):
        with self.lock:
            if type(revision) is not int or revision != self.revision: raise HvpnError('revision_conflict')
            library.prepare(self, state)
            if 'knownNetworks' not in state:
                state['knownNetworks'] = self.state.get('knownNetworks', [])
            validated = validate_state(state)
            # Older open tabs must not erase the saved family policy.
            if 'ipMode' not in state.get('settings', {}):
                validated['settings']['ipMode'] = self.state['settings'].get('ipMode', 'auto')
            if 'probeConcurrency' not in state.get('settings', {}):
                validated['settings']['probeConcurrency'] = self.state['settings'].get('probeConcurrency', DEFAULT_PROBE_LIMIT)
            if 'disableIPCheck' not in state.get('settings', {}):
                validated['settings']['disableIPCheck'] = self.state['settings'].get('disableIPCheck', False)
            deleted_source = library.manage(self, state)
            supplied_profiles = {p['id']: p for p in state['profiles']}
            # Server-owned lists cannot be deleted accidentally by a stale editor.
            old_configs = {c['id']: c for p in self.state['profiles'] for c in p['configs']}
            for p in validated['profiles']:
                old_p = self.profile(p['id'])
                if old_p and old_p.get('routingProfileId') and 'routingProfileId' not in supplied_profiles[p['id']]:
                    # An old panel does not know about the binding. Preserve both rule sets.
                    for key in ('routingProfileId', 'customRouting', 'routing'):
                        p[key] = old_p[key]
                if old_p and 'icon' not in supplied_profiles[p['id']]:
                    p['icon'] = old_p.get('icon', '')
                if old_p and old_p.get('networkFilters') and not {'networkFilters', 'networkRule'}.intersection(supplied_profiles[p['id']]):
                    p['networkFilters'] = old_p['networkFilters']
                if old_p and 'autoConnect' not in supplied_profiles[p['id']]:
                    p['autoConnect'] = old_p.get('autoConnect', False)
                if (old_p and p['type'] == old_p['type'] == 'openvpn'
                        and 'username' not in supplied_profiles[p['id']]):
                    # Older clients and partial profile updates must not erase
                    # an explicitly remembered login. An explicit blank clears it.
                    p['username'] = old_p.get('username', '')
                if old_p and old_p.get('customSourceId') and old_p['type'] == p['type']:
                    p['customSourceId'] = old_p['customSourceId']
                for c in p['configs']:
                    old = old_configs.get(c['id'])
                    if old:
                        if old.get('sourceId'):
                            c['sourceId'] = old['sourceId']
                        else:
                            c.pop('sourceId', None)
                        if 'filters' not in next(raw for raw in supplied_profiles[p['id']]['configs'] if raw['id']==c['id']):
                            c['filters'] = old.get('filters', [])
                    elif c.get('sourceId'):
                        library.attach(self, p, c)
                    if old and (c['id'] in self.sources or old.get('sourceId')):
                        # A stale browser must not reinterpret a private key as
                        # an HTTPS subscription or change its source type.
                        c['kind'] = old['kind']
                        controls = {x['id']: x for x in c['servers']}
                        c['servers'] = [{**s, **{k: controls.get(s['id'], s)[k] for k in ('priority', 'enabled')}} for s in old['servers']]
                if old_p:
                    controls = {s['id']: s for s in p['archive']}
                    p['archive'] = [{**s, **{k: controls.get(s['id'], s)[k] for k in ('priority', 'enabled')}} for s in old_p['archive']]
                    # Keep the last version for manual recovery, but never let
                    # failover reconnect via a source the user just removed.
                    remaining = {c['id'] for c in p['configs']}
                    active = {s['id'] for c in p['configs'] for s in c['servers']}
                    archived = {s['id']: s for s in p['archive'] if s['id'] not in active}
                    for old in old_p['configs']:
                        if old['id'] not in remaining:
                            for server in old['servers']:
                                if server['id'] not in active:
                                    archived[server['id']] = {**server, 'sourceId':old.get('sourceId',''), 'enabled': False, 'sourceNames': list(dict.fromkeys(server.get('sourceNames', []) + [old['name']]))}
                    if deleted_source:
                        archived = {key: node for key, node in archived.items()
                                    if node.get('sourceId') != deleted_source}
                    p['archive'] = list(archived.values()) if p['type'] == 'subscription' else []
            valid_sources = {c['id'] for p in validated['profiles'] if p['type'] == 'subscription' for c in p['configs']}
            valid_imports = {c['id'] for p in validated['profiles'] if p['type'] == 'openvpn' for c in p['configs']}
            self.sources = {cid: url for cid, url in self.sources.items() if cid in valid_sources}
            self.imports = {cid: bundle for cid, bundle in self.imports.items() if cid in valid_imports}
            # Private seeds never cross the panel API. Rotate on a change of protocol.
            keys = {}
            for profile in validated['profiles']:
                if profile['type'] in ('ssh', 'wireguard'):
                    pid = profile['id']
                    if pid in self.customKeys and (self.profile(pid) or {}).get('type') == profile['type']:
                        keys[pid] = self.customKeys[pid]
                    elif profile.get('customSourceId'):
                        keys[pid] = library.entry(self,profile['customSourceId'],profile['type'])['key']
                    else:
                        keys[pid] = base64.b64encode(os.urandom(32)).decode('ascii')
            for p in validated['profiles']:
                old = self.profile(p['id'])
                if p.get('customSourceId') and old and 'custom' in p and old.get('custom') != p['custom']:
                    for other in validated['profiles']:
                        if other != p and other.get('customSourceId') == p['customSourceId']:
                            other['custom'] = dict(p['custom'], all=other['custom'].get('all',False))
            self.customKeys = keys
            self.state = validated; self.initialized = True; self.revision += 1; self.save()

    def set_username(self, pid, username):
        """Remember an explicitly submitted login; passwords and OTPs never enter storage."""
        username = login_name(username)
        with self.lock:
            profile = self.profile(pid)
            if not profile or profile['type'] != 'openvpn':
                raise HvpnError('Логин можно сохранить только для профиля OpenVPN')
            if profile.get('username', '') == username:
                return False
            profile['username'] = username
            self.revision += 1
            self.save()
            return True

    def public_state(self):
        with self.lock:
            result = copy.deepcopy(self.state)
            secret_parts = [item for url in set(self.sources.values()) | {v['url'] for v in self.library.values() if v.get('url')} for item in _url_private_values(url)]
            result['sourceLibrary'] = library.public(self, lambda name: _safe_name(name, secret_parts, 'источника'))
            for p in result['profiles']:
                p['name'] = _safe_name(p['name'], secret_parts, 'профиля')
                p['description'] = _safe_name(p['description'], secret_parts, '') if p['description'] else ''
                for c in p['configs']:
                    c['name'] = _safe_name(c['name'], secret_parts, 'конфигурации')
                    c['sourceLabel'] = ('VLESS' if c['kind'] == 'vless' else urlsplit(self.sources[c['id']]).hostname) if c['id'] in self.sources else c['sourceLabel']
                    c['sourceConfigured'] = c['id'] in self.sources or (c['kind'] == 'static' and bool(c['servers']))
                    c['imported'] = c['id'] in self.imports
                    if c['imported'] and p['type'] == 'openvpn':
                        bundle = self.imports[c['id']]
                        c['openvpnRulesImported'] = bundle.get('server_rules_imported') is True
                        if bundle.get('route_metadata') is not None:
                            c['openvpnRoutes'] = public_work_routes(bundle['route_metadata'])
                        else:
                            c['openvpnRoutesError'] = 'Не удалось прочитать маршруты импортированного файла'
                    for s in c['servers']:
                        s['name'] = _safe_name(s['name'], secret_parts, s['type'])
                        s.update(node_support(self.nodes.get(s['id'])))
                        s['filterParameters'] = library.parameters(self.nodes.get(s['id']))
                for s in p['archive']:
                    s['name'] = _safe_name(s['name'], secret_parts, s['type'])
                    s['sourceNames'] = [_safe_name(x, secret_parts, 'конфигурации') for x in s.get('sourceNames', [])]
                    s.update(node_support(self.nodes.get(s['id'])))
            return result

    def import_server_rules_once(self, pid, cid, metadata, *, bundle_folder):
        """Copy the first PUSH into editable rules; reconnect never restores deletions."""
        facts = work_route_metadata(metadata)
        with self.lock:
            bundle = self.imports.get(cid)
            profile = self.profile(pid)
            if (not bundle or not profile or profile['type'] != 'openvpn'
                    or not any(c['id'] == cid for c in profile['configs'])
                    or bundle.get('folder') != bundle_folder or bundle.get('server_rules_imported')):
                return False
            merge_work_rules(profile, facts)
            bundle['server_route_snapshot'] = facts
            bundle['server_rules_imported'] = True
            self.revision += 1
            self.save()
            return True

    def set_source(self, pid, cid, url):
        from subscription_catalog import _validated_url
        try: _validated_url(url)
        except Exception: raise HvpnError('Нужна корректная HTTPS-ссылка подписки') from None
        with self.lock:
            p, c = self.config(pid, cid)
            if p['type'] != 'subscription': raise HvpnError('Этот профиль не использует подписки')
            if c['kind'] != 'url': raise HvpnError('Ссылка доступна только для HTTPS-подписки.')
            for _, target in library.related(self,p,c):
                self.sources[target['id']] = url
                target['sourceLabel'] = urlsplit(url).hostname
            self.revision += 1; self.save()

    def import_vless(self, pid, cid, key, name, revision, *, create_profile_name=None):
        """Atomically add/replace one static source; reuse archive/version rules."""
        ident(pid); ident(cid)
        key = None if key in ('', None) else single_vless(key)
        name = label(name, 200)
        if not name: raise HvpnError('Укажи название конфигурации')
        if create_profile_name is not None:
            create_profile_name = label(create_profile_name, 200)
            if not create_profile_name: raise HvpnError('Укажи название профиля')
            if not key: raise HvpnError('Вставь VLESS-ключ')
        with self.lock:
            if type(revision) is not int or revision != self.revision: raise HvpnError('revision_conflict')
            p = self.profile(pid)
            if create_profile_name is not None:
                if p: raise HvpnError('Профиль с этим идентификатором уже существует')
                if len(self.state['profiles']) >= 40: raise HvpnError('Можно создать до 40 профилей')
                candidate = copy.deepcopy(self.state)
                candidate['profiles'].insert(len(candidate['profiles']) - 1, {
                    'id': pid, 'name': create_profile_name, 'type': 'subscription', 'configs': [], 'routing': {}})
                p = next(p for p in validate_state(candidate)['profiles'] if p['id'] == pid)
            elif not p or p['type'] != 'subscription':
                raise HvpnError('VLESS-ключ можно добавить в профиль подписок')
            existing = next((c for c in p['configs'] if c['id'] == cid), None)
            if existing and existing['kind'] != 'vless':
                raise HvpnError('Эта конфигурация не является отдельным VLESS-ключом')
            if any(c['id'] == cid for other in self.state['profiles'] if other['id'] != pid for c in other['configs']):
                raise HvpnError('Идентификатор конфигурации уже занят')
            if not existing and len(p['configs']) >= 100: raise HvpnError('В профиле может быть до 100 конфигураций')
            if not key and not (existing and cid in self.sources): raise HvpnError('Вставь VLESS-ключ')
            before = self._snapshot()
            try:
                if create_profile_name is not None:
                    self.state['profiles'].insert(len(self.state['profiles']) - 1, p)
                    self.initialized = True
                if not existing:
                    existing = {'id': cid, 'name': name, 'kind': 'vless', 'filename': '', 'sourceLabel': 'VLESS',
                                'enabled': True, 'servers': []}
                    p['configs'].append(existing)
                existing.update(name=name)
                p['example'] = False
                if key:
                    for _, target in library.related(self,p,existing):
                        self.sources[target['id']] = key
                    self.refresh(pid, cid)
                else:
                    self.revision += 1; self.save()
            except Exception:
                for field, value in before.items(): setattr(self, field, value)
                raise

    def import_vless_batch(self, pid, configs, revision, *, create_profile_name=None):
        """Validate every key before adding any configuration; commit once."""
        ident(pid)
        configs = sequence(configs, 100)
        if not configs: raise HvpnError('Добавь хотя бы одну конфигурацию')
        parsed, ids = [], set()
        for index, value in enumerate(configs):
            try:
                value = mapping(value)
                cid, name = ident(value.get('id')), label(value.get('name'))
                if cid in ids: raise HvpnError('Идентификаторы конфигураций не должны повторяться')
                if not name: raise HvpnError('Укажи название конфигурации')
                key, nodes = parse_server_keys(value.get('key'), value.get('kind', 'vless'),
                                               value.get('skipInvalid') is True)
            except HvpnError as error:
                raise HvpnError(f'Конфигурация {index + 1}: {error}') from None
            ids.add(cid)
            parsed.append((cid, name, key, nodes))
        if create_profile_name is not None:
            create_profile_name = label(create_profile_name)
            if not create_profile_name: raise HvpnError('Укажи название профиля')
        with self.lock:
            if type(revision) is not int or revision != self.revision: raise HvpnError('revision_conflict')
            p = self.profile(pid)
            if create_profile_name is not None:
                if p: raise HvpnError('Профиль с этим идентификатором уже существует')
                if len(self.state['profiles']) >= 40: raise HvpnError('Можно создать до 40 профилей')
                candidate = copy.deepcopy(self.state)
                candidate['profiles'].insert(len(candidate['profiles']) - 1, {
                    'id': pid, 'name': create_profile_name, 'type': 'subscription', 'configs': [], 'routing': {}})
                p = next(p for p in validate_state(candidate)['profiles'] if p['id'] == pid)
            elif not p or p['type'] != 'subscription':
                raise HvpnError('VLESS-ключи можно добавить в профиль подписок')
            if len(p['configs']) + len(parsed) > 100: raise HvpnError('В профиле может быть до 100 конфигураций')
            existing_ids = {c['id'] for profile in self.state['profiles'] for c in profile['configs']}
            if ids & existing_ids: raise HvpnError('Идентификатор конфигурации уже занят')
            before = self._snapshot()
            try:
                if create_profile_name is not None:
                    self.state['profiles'].insert(len(self.state['profiles']) - 1, p)
                    self.initialized = True
                for cid, name, key, nodes in parsed:
                    c = {'id': cid, 'name': name, 'kind': 'vless' if key else 'static', 'filename': '',
                         'sourceLabel': next(iter(nodes.values()))['type'], 'enabled': True, 'servers': []}
                    p['configs'].append(c)
                    if key:
                        self.sources[cid] = key
                    self._merge_catalog(p, c, nodes)
                p['example'] = False
                self.revision += 1; self.save()
            except Exception:
                for field, value in before.items(): setattr(self, field, value)
                raise

    def refresh(self, pid, cid, fetcher=fetch_subscription_bytes):
        with self.lock:
            p, c = self.config(pid, cid)
            url = self.sources.get(cid)
            if not url: raise HvpnError('Вставь ссылку подписки заново: в макете она не сохранялась')
            is_vless = c['kind'] == 'vless'
        try:
            incoming = parse_private_nodes(url.encode('utf-8') if is_vless else fetcher(url))
        except HvpnError:
            raise
        except Exception:
            raise HvpnError('Не удалось загрузить подписку; предыдущая версия сохранена') from None
        with self.lock:
            p, c = self.config(pid, cid)
            if self.sources.get(cid) != url: raise HvpnError('Ссылка изменилась во время обновления')
            self.merge_source(p, c, incoming)
            self.revision += 1; self.save()

    def merge_source(self, p, c, incoming):
        for profile, target in library.related(self, p, c):
            self._merge_catalog(profile, target, incoming)

    def _merge_catalog(self, p, c, incoming):
        """Merge validated private nodes while the caller holds the store lock."""
        cid = c['id']
        if len(set(self.nodes) | set(incoming)) > 20000: raise HvpnError('Достигнут лимит сохранённых версий серверов')
        # A parser upgrade recognizes the exact same previously rejected
        # URI. Rekey ALL references atomically, so a disabled copy in another
        # configuration still wins and its priority is not temporarily lost.
        migrated = {n['previous_unsupported_id']: sid for sid, n in incoming.items()
                    if n.get('outbound') and not n.get('unsupported')
                    and self.nodes.get(n.get('previous_unsupported_id'), {}).get('unsupported')}
        from transfer import server_signature
        by_signature = {}
        for sid, incoming_node in incoming.items():
            key = server_signature(incoming_node)
            if key:
                by_signature[key] = sid if key not in by_signature else None
        for old in c['servers']:
            sid = old['id']
            match = by_signature.get(server_signature(self.nodes.get(sid)))
            if sid not in incoming and match:
                migrated[sid] = match
        def rekey(rows):
            result = {}
            for original in rows:
                row = {**original, 'id': migrated.get(original['id'], original['id'])}
                previous = result.get(row['id'])
                if previous:
                    row['priority'] = max(previous['priority'], row['priority'])
                    row['enabled'] = previous['enabled'] and row['enabled']
                    if 'sourceNames' in previous or 'sourceNames' in row:
                        row['sourceNames'] = list(dict.fromkeys(previous.get('sourceNames', []) + row.get('sourceNames', [])))
                result[row['id']] = row
            return list(result.values())
        if migrated:
            for other in p['configs']:
                other['servers'] = rekey(other['servers'])
            p['archive'] = rekey(p['archive'])
        old = {s['id']: s for s in c['servers']}
        archive = {s['id']: s for s in p['archive']}
        elsewhere = {s['id'] for other in p['configs'] if other['id'] != cid for s in other['servers']}
        for sid, s in old.items():
            if c.get('kind')=='url' and sid not in incoming:
                archive.pop(sid,None)
            if sid not in incoming and sid not in elsewhere and c.get('kind') != 'url':
                archive[sid] = {**s, 'sourceId': c.get('sourceId',''), 'sourceNames': list(dict.fromkeys(s.get('sourceNames', []) + [c['name']]))}
        current = []
        for sid, n in incoming.items():
            old_unsupported = n.get('previous_unsupported_id')
            previous = (old.get(sid) or archive.get(sid) or old.get(old_unsupported) or archive.get(old_unsupported)
                        or old.get(n['legacy_id']) or archive.get(n['legacy_id']) or {})
            current.append({'id': sid, 'name': n['name'], 'type': n['type'], 'priority': previous.get('priority', 0), 'enabled': previous.get('enabled', True)})
            archive.pop(sid, None)
            if n['legacy_id'] not in self.nodes:
                archive.pop(n['legacy_id'], None)
        c['servers'] = current; p['archive'] = list(archive.values())
        self.nodes.update(incoming)

    def import_files(self, pid, cid, files, consent, *, source_name=None):
        if consent is not True or not isinstance(files, list) or not 1 <= len(files) <= 100:
            raise HvpnError('Выбери комплект OpenVPN и подтверди доступ к сертификатам')
        if source_name is None:
            with self.lock:
                p, c = self.config(pid, cid)
                if p['type'] != 'openvpn': raise HvpnError('Импорт файлов доступен для OpenVPN')
        incoming = Path(tempfile.mkdtemp(prefix='import-', dir=self.directory)); os.chmod(incoming, 0o700)
        destination = self.directory / ('bundle-' + os.urandom(12).hex())
        try:
            total = 0; names = set(); configs = []
            for entry in files:
                entry = mapping(entry)
                name = entry.get('name')
                if not isinstance(name, str) or not 1 <= len(name) <= 255 or any(ord(c) < 32 for c in name) or Path(name).name != name or name in names or name in {'.', '..'} or '\\' in name:
                    raise HvpnError('Некорректное имя файла')
                names.add(name)
                if not isinstance(entry.get('contentBase64'), str) or len(entry['contentBase64']) > 44 * 1024 * 1024:
                    raise HvpnError('Комплект файлов превышает допустимый размер')
                try: raw = base64.b64decode(entry['contentBase64'], validate=True)
                except Exception: raise HvpnError('Не удалось прочитать выбранные файлы') from None
                total += len(raw)
                if total > 32 * 1024 * 1024: raise HvpnError('Комплект файлов превышает 32 MiB')
                private_write(incoming / name, raw)
                if Path(name).suffix.lower() in {'.ovpn', '.conf', '.zip'}: configs.append(name)
            if len(configs) != 1: raise HvpnError('В комплекте должен быть один конфиг OpenVPN или ZIP')
            if Path(configs[0]).suffix.lower() == '.zip':
                import_work_profile({'folder': str(incoming), 'selected_file': configs[0]}, destination)
                metadata = json.loads(_read_regular(destination / 'manifest.json', 2 * 1024 * 1024))
            else:
                def read_ref(name):
                    if name not in names: raise EngineError('Нет сертификата в выбранном комплекте')
                    return (incoming / name).read_bytes()
                normalized, credentials, metadata = normalize_profile((incoming / configs[0]).read_bytes(), read_ref)
                destination.mkdir(mode=0o700)
                private_write(destination / 'profile.ovpn', normalized)
                for name, value in credentials.items(): private_write(destination / name, value)
                private_json(destination / 'manifest.json', metadata)
            with self.lock:
                metadata = work_route_metadata(metadata)
                bundle = dict(folder=str(destination), selected_file='profile.ovpn',
                              route_metadata=metadata, file_rules_imported=source_name is None,
                              server_rules_imported=False)
                if source_name is not None:
                    if cid in self.library:
                        raise HvpnError('Источник уже существует.')
                    self.library[cid] = dict(type='openvpn', kind='file', name=source_name, bundle=bundle,
                                             config=dict(id=cid, kind='file', filename=configs[0],
                                                         sourceLabel='', servers=[]))
                else:
                    p, c = self.config(pid, cid)
                    merge_work_rules(p, metadata)
                    for _, other in library.related(self,p,c):
                        self.imports[other['id']] = copy.deepcopy(bundle)
                        other['filename'] = configs[0]
                self.revision += 1; self.save()
        except (EngineError, OSError, ValueError):
            shutil.rmtree(destination, ignore_errors=True)
            raise HvpnError('Не удалось импортировать OpenVPN. Проверь конфиг и полный комплект сертификатов/ключей') from None
        finally:
            shutil.rmtree(incoming, ignore_errors=True)
