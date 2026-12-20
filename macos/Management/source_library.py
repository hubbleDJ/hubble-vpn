"""Private source library. Bindings own policy. Only summaries reach WebKit."""
import copy
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from h_vpn_store import HvpnError, ident, label, mapping, sequence, node_support, display_parameter

FIELDS = {'name', 'type', 'security', 'x-durev-block', 'x-durev-type', 'x-durev-prio',
          'x-durev-fixed', 'x-durev-sni-change', 'concurrency'}
CUSTOM = ('ssh', 'wireguard', 'bypass')


def filters(raw):
    result = []
    for item in sequence(raw, 16):
        field = mapping(item).get('field')
        value = label(item.get('value'), 120).strip()
        if not isinstance(field,str) or field not in FIELDS or not value or type(item.get('exclude')) is not bool:
            raise HvpnError('Проверь поле, условие и значение фильтра.')
        result.append(dict(field=field, value=value, exclude=item['exclude']))
    return result


def parameters(node):
    if not node:
        return {}
    values = node_support(node).get('parameterValues', {})
    stream = (node.get('outbound') or {}).get('streamSettings') or {}
    for key, prop, default in [('type','network','tcp'), ('security','security','none')]:
        if key not in values:
            values[key] = display_parameter(key, stream.get(prop, default))
    return values


def matches(rules, server, nodes):
    if not rules:
        return True
    params = parameters(nodes.get(server['id']))
    for rule in rules:
        field, value = rule['field'], rule['value'].lower()
        match = (value in server['name'].lower() if field == 'name'
                 else value == (params.get(field) or '').lower())
        if match == rule['exclude']:
            return False
    return True


def apply_filters(store):
    for p in store.state['profiles']:
        if p['type'] != 'subscription':
            continue
        configs = p['configs']
        for c in configs:
            for row in c['servers']:
                row['filtered'] = not matches(c.get('filters'), row, store.nodes)
        for row in p['archive']:
            # Removed sources and unmatched historic rows must not provide
            # a back door around a restrictive filter.
            origin = row.get('sourceId')
            owners = [c for c in configs if (c.get('sourceId') == origin if origin
                      else c['name'] in row.get('sourceNames', []))]
            row['filtered'] = (not any(c['enabled'] and matches(c.get('filters'), row, store.nodes)
                                      for c in owners) if owners
                               else bool(origin) or any(c.get('filters') for c in configs))


def bindings(store, source_id):
    return [(p, c) for p in store.state['profiles'] for c in p['configs']
            if c.get('sourceId') == source_id and source_id]


def related(store, p, c):
    return bindings(store, c.get('sourceId')) or [(p,c)]


def stable(kind, cid):
    # Stable on read-only migration. No URL or secret in a public ID.
    return 'src-' + uuid.uuid5(uuid.NAMESPACE_OID, kind + ':' + cid).hex


def sync(store):
    # Rebuild the runtime projection after each atomic catalog change.
    entries = store.library
    by_url = {v['url']: key for key, v in entries.items() if v.get('url')}
    refreshed = set()
    for p in store.state['profiles']:
        kind = p['type']
        if kind in CUSTOM:
            sid = p.get('customSourceId') or stable(kind, p['id'])
            if sid in entries and not p.get('customSourceId'):
                sid = 'src-' + uuid.uuid4().hex
            p['customSourceId'] = sid
            previous = entries.get(sid, {})
            entries[sid] = dict(name=previous.get('name') or p['name'], type=kind, kind=kind,
                                custom=p.get('custom', {}), key=store.customKeys.get(p['id']))
            if kind == 'wireguard' and previous.get('peer'):
                entries[sid]['peer'] = previous['peer']
        for c in p['configs']:
            cid = c['id']
            url, bundle = store.sources.get(cid), store.imports.get(cid)
            if not (url or bundle or c.get('servers')):
                continue
            sid = c.get('sourceId') or stable(kind, cid)
            if not c.get('sourceId') and sid in entries:
                sid = 'src-' + uuid.uuid4().hex
            # Explicit library copies may intentionally share a URL.
            if url and not (c.get('sourceId') and sid in entries):
                sid = by_url.setdefault(url, sid)
            if sid in refreshed and (entries[sid]['type'] != kind or entries[sid].get('url') != url):
                raise HvpnError('У привязок одного источника разные параметры подключения.')
            c['sourceId'] = sid
            if sid in refreshed and (entries[sid]['config']['servers'] or not c['servers']):
                continue
            refreshed.add(sid)
            sample = dict(id=cid, kind=c['kind'], filename=c.get('filename',''),
                          sourceLabel=c.get('sourceLabel',''),
                          servers=[dict(id=s['id'], name=s['name'], type=s['type'], priority=0, enabled=True)
                                   for s in c['servers']])
            entries[sid] = dict(type=kind, kind=c['kind'], name=entries.get(sid, {}).get('name') or c['name'],
                                url=url, bundle=bundle, config=sample)
    apply_filters(store)


def public(store, safe):
    result = []
    for sid, v in store.library.items():
        users = [p['id'] for p in store.state['profiles'] if p.get('customSourceId') == sid
                 or any(c.get('sourceId') == sid for c in p['configs'])]
        servers = []
        for row in v.get('config', {}).get('servers', []):
            support = node_support(store.nodes.get(row['id']))
            servers.append(dict(id=row['id'], name=safe(row['name']), type=row['type'],
                                supported=support['supported'], supportStatus=support['supportStatus']))
        result.append(dict(id=sid, servers=servers, type=v['type'], kind=v['kind'], name=safe(v['name']),
                           count=len(servers), users=users,
                           host=urlsplit(v['url']).hostname if v.get('url') and v['kind']=='url' else ''))
    return result


def pack(stored):
    # Active sources reference the existing catalog (also read directly by
    # Go). Preserve the last private snapshot when its final user detaches.
    live = {c.get('sourceId') for p in stored['state']['profiles'] for c in p['configs']}
    live.update(p.get('customSourceId') for p in stored['state']['profiles'])
    for sid,v in stored['library'].items():
        if sid in live:
            for key in ('config','url','bundle','custom','key'):
                v.pop(key,None)
        elif v.get('bundle'):
            v['bundle']['folder'] = Path(v['bundle']['folder']).name
    first = {}
    aliases = {}
    for cid, value in list(stored['sources'].items()):
        if value in first:
            aliases[cid] = first[value]
            del stored['sources'][cid]
        else:
            first[value] = cid
    stored['sourceAliases'] = aliases


def entry(store, sid, kind):
    item = store.library.get(ident(sid))
    if not item or item['type'] != kind:
        raise HvpnError('Источник не найден или несовместим с профилем.')
    return item


def prepare(store, state):
    for p in sequence(mapping(state).get('profiles'), 40):
        if mapping(p).get('customSourceId') and not store.profile(p.get('id')):
            if p.get('type') not in CUSTOM:
                raise HvpnError('Проверь тип профиля.')
            v = entry(store, p['customSourceId'], p['type'])
            if p['type'] != 'bypass':
                p['custom'] = dict(v['custom'], all=False)
                allowed = v.get('peer', {}).get('allowed', [])
                if allowed and '0.0.0.0/0' not in allowed and not p.get('routingProfileId'):
                    routes = mapping(p.setdefault('routing', {}))
                    if not routes.get('proxy'):
                        routes['proxy'] = ['ip_cidr:' + network for network in allowed]


def attach(store, profile, c):
    v = entry(store, c['sourceId'], profile['type'])
    snapshot = copy.deepcopy(v['config'])
    snapshot.pop('id')
    c.update(snapshot)
    if v.get('url'):
        store.sources[c['id']] = v['url']
    if v.get('bundle'):
        bundle = copy.deepcopy(v['bundle'])
        bundle['folder'] = str(store.directory / Path(bundle['folder']).name)
        bundle['server_rules_imported'] = False
        if bundle.get('route_metadata') is not None:
            from h_vpn_store import merge_work_rules
            merge_work_rules(profile, bundle['route_metadata'])
            bundle['file_rules_imported'] = True
        store.imports[c['id']] = bundle


def manage(store, state):
    action = state.get('libraryChange')
    if not action:
        return
    sid = ident(mapping(action).get('id'))
    if sid not in store.library:
        raise HvpnError('Источник больше не существует.')
    if action.get('remove') is True:
        bound = {c['id'] for _, c in bindings(store, sid)}
        custom = {p['id'] for p in store.state['profiles'] if p.get('customSourceId') == sid}
        emptied = {p['id'] for p in state['profiles'] if p.get('type') == 'subscription'
                   and not p.get('configs') and not p.get('customSourceId')}
        # Only accept a confirmed detach of the exact set shown by the panel.
        if (sorted(bound) != action.get('detach', [])
                or sorted(custom) != action.get('empty', []) or not custom <= emptied
                or any(p.get('customSourceId') == sid for p in state['profiles'])
                or any(c['id'] in bound or c.get('sourceId') == sid
                       for p in state['profiles'] for c in p.get('configs', []))):
            raise HvpnError('Привязки источника изменились. Проверь профили.')
        del store.library[sid]
        return sid
    else:
        name = label(action.get('name'), 80).strip()
        if not name:
            raise HvpnError('Укажи название источника.')
        store.library[sid]['name'] = name


def wireguard_profile(raw):
    """Import the supported single-peer subset. Never echo config text."""
    import base64
    import ipaddress
    from h_vpn_store import custom_endpoint
    try:
        if isinstance(raw,str) and raw.strip().startswith('vpn://') and len(raw)<=262144:
            from h_vpn_store import _shared_parse
            raw = (_shared_parse(raw.strip()) or {}).get('WireGuard')
        if not isinstance(raw, str) or len(raw) > 65536:
            raise ValueError
        sections = {'[Interface]': {'Address', 'PrivateKey', 'DNS', 'MTU'},
                    '[Peer]': {'Endpoint', 'PublicKey', 'AllowedIPs', 'PresharedKey', 'PersistentKeepalive'}}
        extensions = {'Jc','Jmin','Jmax','S1','S2','S3','S4','H1','H2','H3','H4','I1','I2','I3','I4','I5'}
        sections['[Interface]'].update(extensions)
        seen, fields, section = set(), {}, ''
        for line in raw.lstrip('\ufeff').splitlines():
            line = line.partition('#')[0].strip()
            if not line:
                continue
            if line in sections and line not in seen:
                section = line
                seen.add(line)
                continue
            field, _, value = line.partition('=')
            field, value = field.strip(), value.strip()
            if not value or field not in sections[section] or field in fields:
                raise ValueError
            fields[field] = value
        for key in ('PrivateKey', 'PublicKey', 'PresharedKey'):
            if key in fields:
                binary = base64.b64decode(fields[key], validate=True)
                if len(binary) != 32 or binary == bytes(32):
                    raise ValueError
        host, port = fields['Endpoint'].rsplit(':', 1)
        if host.startswith('[') and host.endswith(']'):
            host = str(ipaddress.IPv6Address(host[1:-1]))
        addresses = [str(ipaddress.ip_interface(a.strip()).ip) for a in fields['Address'].split(',')]
        dns = [str(ipaddress.ip_address(a.strip())) for a in fields['DNS'].split(',')]
        addr = addresses[0]
        endpoint = custom_endpoint(dict(host=host, port=int(port), ip=addr, dns=dns[0],
                                        key=fields['PublicKey']), 'wireguard')
        allowed = list(dict.fromkeys(str(ipaddress.ip_network(c.strip(), strict=False))
                                    for c in fields['AllowedIPs'].split(',')))
        if not 1 <= len(allowed) <= 500:
            raise ValueError
        peer = dict(allowed=allowed, psk=fields.get('PresharedKey', ''))
        if len(addresses)>1: peer['addresses']=addresses
        if len(dns)>1: peer['dnsList']=dns
        awg = {k.lower():fields[k] for k in extensions if k in fields}
        if awg:
            if not {'jc','jmin','jmax','s1','s2','h1','h2','h3','h4'} <= awg.keys():
                raise ValueError
            peer['awg'] = awg
        for field, attr, low, high in [('MTU','mtu',576,9000), ('PersistentKeepalive','keepalive',0,65535)]:
            if field in fields:
                peer[attr] = int(fields[field])
                if not low <= peer[attr] <= high:
                    raise ValueError
        return dict(custom=endpoint, key=fields['PrivateKey'], peer=peer)
    except (ValueError, KeyError, TypeError):
        raise HvpnError('Проверь WireGuard. Нужны один Peer, IP, DNS, ключи, Endpoint и AllowedIPs. Допускаются PresharedKey, MTU и PersistentKeepalive.') from None


def wireguard_text(endpoint, seed, peer):
    """Serialize a bound endpoint for the private cross-platform transfer only."""
    host = endpoint['host']
    if ':' in host:
        host = '[' + host + ']'
    lines = ['[Interface]', 'PrivateKey = ' + seed, 'Address = ' + ', '.join(a+('/128' if ':' in a else '/32') for a in peer.get('addresses',[endpoint['ip']])),
             'DNS = ' + ', '.join(peer.get('dnsList',[endpoint['dns']]))]
    for k,v in peer.get('awg',{}).items():
        lines.append(k.capitalize()+' = '+v)
    if 'mtu' in peer:
        lines.append('MTU = ' + str(peer['mtu']))
    lines.extend(['[Peer]', 'PublicKey = ' + endpoint['key'],
                  'Endpoint = ' + host + ':' + str(endpoint['port']),
                  'AllowedIPs = ' + ', '.join(peer['allowed'])])
    if peer.get('psk'):
        lines.append('PresharedKey = ' + peer['psk'])
    if 'keepalive' in peer:
        lines.append('PersistentKeepalive = ' + str(peer['keepalive']))
    return '\n'.join(lines)


def create(store, data):
    """Validate a local source and commit it without creating a profile."""
    import base64
    import os
    from h_vpn_store import custom_endpoint, parse_server_keys, parse_private_nodes
    sid = ident(data.get('configId'))
    name = label(data.get('name'), 80)
    kind = data.get('kind')
    if not name or not sid.startswith('src-') or sid in store.library:
        raise HvpnError('Проверь название и идентификатор нового источника.')
    if kind == 'openvpn':
        return store.import_files(None, sid, data.get('files'), data.get('consent'), source_name=name)
    item = dict(type=kind, kind=kind, name=name)
    if kind in ('vless', 'hysteria2', 'static'):
        raw = data.get('key')
        if kind == 'static':
            if not isinstance(raw, str) or not raw.strip() or len(raw) > 2 * 1024 * 1024:
                raise HvpnError('Вставь конфигурацию Xray или список ключей до 2 МБ.')
            rows = parse_private_nodes(raw.encode('utf-8'))
            if hasattr(rows, 'check_revision'):
                rows.check_revision(data)
            if not any(not n.get('unsupported') for n in rows.values()):
                raise HvpnError('В конфигурации нет поддерживаемых серверов.')
        else:
            key, rows = parse_server_keys(raw, kind, data.get('skipInvalid') is True)
            if key:
                if any(v.get('url') == key for v in store.library.values()):
                    raise HvpnError('Такой ключ уже есть в источниках.')
                item['url'] = key
            else:
                # A local set shares the existing static archive representation.
                kind = 'static'
                if any(v.get('kind') == kind and
                       {s['id'] for s in v['config']['servers']} == rows.keys() for v in store.library.values()):
                    raise HvpnError('Такой набор серверов уже есть в источниках.')
        if len(set(store.nodes) | set(rows)) > 20000:
            raise HvpnError('Достигнут лимит сохранённых версий серверов.')
        servers = [dict(id=k, name=n['name'], type=n['type'], priority=0, enabled=True)
                   for k, n in rows.items()]
        types = {s['type'] for s in servers}
        item.update(type='subscription', kind=kind, config=dict(id=sid, kind=kind, filename='',
                    sourceLabel=next(iter(types)) if len(types)==1 else 'Xray', servers=servers))
        store.nodes.update(rows)
    elif kind == 'wireguard' and 'file' in data:
        item.update(wireguard_profile(data['file']))
    elif kind in ('ssh', 'wireguard'):
        endpoint = custom_endpoint(data.get('custom'), kind)
        item.update(custom=dict(endpoint, all=False), key=base64.b64encode(os.urandom(32)).decode('ascii'))
    elif kind == 'bypass':
        item.update(custom={}, key=None)
    else:
        raise HvpnError('Неизвестный тип источника.')
    store.library[sid] = item
    store.revision += 1
    store.save()


def update_subscription(editor, data, refresh, fetch, parse):
    """Fetch outside the catalog lock. Only commit a successfully parsed replacement."""
    from subscription_catalog import _validated_url
    sid = ident(data.get('configId'))
    create = not refresh and data.get('create') is True
    with editor() as store:
        if create:
            if sid in store.library or not sid.startswith('src-'):
                raise HvpnError('Источник уже существует.')
            item = {}
        else:
            item = entry(store, sid, 'subscription')
            if item['kind'] != 'url':
                raise HvpnError('Это не подписка по ссылке.')
        previous = item.get('url')
        previous_revision = store.revision
        name = item.get('name') if refresh else label(data.get('name'), 80).strip()
        if not name:
            raise HvpnError('Укажи название подписки.')
        url = previous if refresh else data.get('url') or previous
        try:
            _validated_url(url)
        except Exception:
            raise HvpnError('Нужна корректная HTTPS-ссылка подписки.') from None
        if not refresh and previous == url:
            item['name'] = name
            store.revision += 1
            store.save()
            return store, dict(sourceId=sid, serverCount=len(item['config']['servers']))
        if previous != url and any(key != sid and v.get('url') == url for key, v in store.library.items()):
            raise HvpnError('Такая подписка уже есть в источниках.')
    try:
        content = fetch(url)
        rows = parse(content)
        if any(node.get("type")=="cstp" for node in rows.values()):
            raise ValueError
        if not any(not row.get('unsupported') for row in rows.values()):
            raise ValueError
    except Exception:
        raise HvpnError('Не удалось загрузить подписку. Проверь ссылку и сеть. Изменения не сохранены.') from None
    with editor() as store:
        current = store.library.get(sid)
        if (store.revision != previous_revision or (current is None) != create or (current or {}).get('url') != previous
                or (current and not refresh and current['name'] != item['name'])):
            raise HvpnError('Источник изменился во время загрузки. Повтори действие.')
        if previous != url and any(key != sid and v.get('url') == url for key, v in store.library.items()):
            raise HvpnError('Такая подписка уже есть в источниках.')
        if len(set(store.nodes) | set(rows)) > 20000:
            raise HvpnError('Достигнут лимит сохранённых версий серверов.')
        if hasattr(rows, 'check_revision'):
            rows.check_revision(data, (x['id'] for x in item.get('config', {}).get('servers', [])))
        host = urlsplit(url).hostname
        targets = bindings(store, sid)
        if targets:
            for profile, cfg in targets:
                store.sources[cfg['id']] = url
                cfg['sourceLabel'] = host
                store._merge_catalog(profile, cfg, rows)
            if not refresh:
                current['name'] = name
        else:
            servers = [dict(id=k, name=n['name'], type=n['type'], priority=0, enabled=True)
                       for k, n in rows.items()]
            store.nodes.update(rows)
            store.library[sid] = dict(type='subscription', kind='url', url=url,
                                      name=current['name'] if refresh else name,
                                      config=dict(id=sid, kind='url', filename='', sourceLabel=host,
                                                  servers=servers))
        store.revision += 1
        store.save()
        return store, dict(sourceId=sid, serverCount=len(rows))
