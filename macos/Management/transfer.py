"""Private transfer codec. Called only by the native app over anonymous pipes."""
import base64
import copy
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile

from engines import _read_regular, normalize_profile, private_write
from h_vpn_store import (HvpnStore, ident, label, mapping, sequence, validate_routing,
                         validate_state, work_route_metadata, _xray_node, single_vless)
from subscription_catalog import _validated_url
from h_vpn_geodata import GeoDataUpdater, FILES, MAX_FILE
from private_storage import private_json
from source_library import wireguard_profile, wireguard_text
from subscriptions import _fragment_settings

MAX_TRANSFER = 192 << 20
ACTIONS = ('proxy', 'ignore', 'block')
GENERAL = {'id': 'general', 'type': 'direct', 'name': 'Общий'}


def require(condition):
    if not condition:
        raise ValueError('invalid transfer')


def index(rows):
    result = {ident(item['id']): item for item in rows}
    require(len(rows) == len(result))
    return result


def dependencies(routing):
    return {gid for ids in routing.get('geo', {}).values() for gid in ids}


def encode(raw):
    return base64.b64encode(raw).decode('ascii')


def dump_bundle(ref):
    folder = Path(ref['folder'])
    require(folder.resolve() == folder)
    files = {'profile.ovpn': encode(_read_regular(folder / 'profile.ovpn', 2 << 20))}
    for path in folder.iterdir():
        if re.fullmatch(r'credential-\d+\.bin', path.name):
            files[path.name] = encode(_read_regular(path, 8 << 20))
    bundle = dict(files=files, pushed=ref.get('server_rules_imported') is True)
    if ref.get('route_metadata'):
        meta = work_route_metadata(ref['route_metadata'])
        if any(meta.values()):
            bundle['routeMetadata'] = meta
    return bundle


def dump_source(store, sid, payload, sync=False):
    item = store.library[sid]
    kind = item['type']
    row = dict(id=sid, type=kind, name=item['name'])
    if kind in ('ssh', 'wireguard'):
        require(sid not in payload['keys'])
        payload['keys'][sid] = item['key']
        row['custom'] = dict(item['custom'], all=False)
        if item.get('peer'):
            row['hvpnAndroidWireGuard'] = wireguard_text(row['custom'], item['key'], item['peer'])
    elif kind != 'bypass':
        # Reuse an exported binding's private blob, never its filters or priorities.
        config = copy.deepcopy(item['config'])
        cid = config['id']
        if not any(c['id'] == cid and c.get('sourceId') == sid
                   for p in payload['profiles'] for c in p['configs']):
            cid = config['id'] = ('config-'+hashlib.sha256(sid.encode()).hexdigest()[:24] if sync else new_id('config'))
            require(not any(c['id'] == cid for p in payload['profiles'] for c in p['configs']))
        row['configs'] = [config]
        if kind == 'openvpn':
            if cid not in payload['bundles']:
                ref = item['bundle']
                folder = Path(ref['folder']).name
                require(re.fullmatch(r'bundle-[a-f0-9]{24}', folder))
                payload['bundles'][cid] = dump_bundle(dict(ref, folder=str(store.directory / folder)))
        else:
            if item.get('url'):
                payload['sources'][cid] = item['url']
            for server in config['servers']:
                node = server['id']
                payload['nodes'][node] = store.nodes[node]
    return row


def package(store, library, choice):
    require(choice['revision'] == store.revision and choice['libraryRevision'] == library['revision'])
    chosen = set(choice['profiles'])
    routes = set(choice['routes'])
    geo = set(choice['geo'])
    profiles, sources, nodes, bundles, keys = [], {}, {}, {}, {}
    configs = set(choice['configs'])
    archives = set(choice['archives'])
    for original in store.state['profiles']:
        if original['id'] not in chosen:
            continue
        p = copy.deepcopy(original)
        pid = p['id']
        chosen.remove(pid)
        profiles.append(p)
        if pid in store.customKeys:
            keys[pid] = store.customKeys[pid]
            peer = store.library.get(p.get('customSourceId'), {}).get('peer')
            if p['type'] == 'wireguard' and peer:
                p['hvpnAndroidWireGuard'] = wireguard_text(p['custom'], keys[pid], peer)
        if p.get('routingProfileId'):
            routes.add(p['routingProfileId'])
        for field in ('routing', 'customRouting'):
            geo.update(dependencies(p.get(field, {})))
        p['configs'] = [c for c in p['configs'] if c['id'] in configs]
        if pid not in archives:
            p['archive'] = []
        else:
            archives.remove(pid)
        for c in p['configs']:
            cid = c['id']
            configs.remove(cid)
            if cid in store.sources:
                sources[cid] = store.sources[cid]
            if cid in store.imports:
                bundles[cid] = dump_bundle(store.imports[cid])
            elif p['type'] == 'openvpn' and c.get('enabled', True):
                raise ValueError('missing OpenVPN bundle')
        for row in p['configs'] + [{'servers': p['archive']}]:
            for server in row['servers']:
                sid = server['id']
                nodes[sid] = store.nodes[sid]
    rules = [r for r in library['profiles'] if r['id'] in routes]
    require(not chosen and not configs and not archives and len(rules) == len(routes))
    for r in rules:
        geo.update(dependencies(r['routing']))
    sets = [g for g in store.state['geoCatalog'] if g['id'] in geo]
    require(len(sets) == len(geo))
    payload = dict(version=1, profiles=profiles, routes=rules, geo=sets,
                   sources=sources, nodes=nodes, bundles=bundles, keys=keys)
    selected = sequence(choice.get('sourceIds', []), 4000)
    if selected:
        require(len(set(selected)) == len(selected))
        payload['library'] = [dump_source(store, ident(sid), payload, choice.get('sync', False)) for sid in selected]
    if choice['settings']:
        payload['settings'] = store.state['settings']
    if choice.get('databases'):
        directory = store.directory / 'geodata'
        require(directory.resolve() == directory)
        current = GeoDataUpdater(store.directory, directory).current()
        require(current)
        files = {}
        for name in FILES:
            path = Path(current['directory']) / name
            require(path.resolve() == path)
            data = _read_regular(path, MAX_FILE)
            require(hashlib.sha256(data).hexdigest() == current['files'][name])
            files[name] = encode(data)
        payload['databases'] = files
    require(selected or profiles or rules or sets or 'settings' in payload or 'databases' in payload)
    return payload


def new_id(prefix):
    return prefix + '-' + os.urandom(12).hex()


def move_geo(rules, ids):
    for action in ACTIONS:
        rules['geo'][action] = [ids[gid] for gid in rules['geo'][action]]


def copy_name(name, existing, limit):
    taken = {v.casefold() for v in existing}
    if name.casefold() not in taken:
        return name
    i = 1
    while True:
        suffix = ' · копия' + (f' {i}' if i > 1 else '')
        candidate = name[:limit-len(suffix)] + suffix
        if candidate.casefold() not in taken:
            return candidate
        i += 1


def check_node(node):
    # Validate exactly the extra fields emitted by the local VLESS parser.
    outbound = copy.deepcopy(node['outbound'])
    require(outbound.pop('tag', node['id']) == node['id'])
    extra = node.get('additional_outbounds', [])
    if extra:
        tag = extra[0]['tag']
        require(re.fullmatch(r'fragment_[a-f0-9]{24}', tag) and outbound['protocol'] == 'vless')
        require(outbound['streamSettings'].pop('sockopt') == {'dialerProxy': tag})
        fragment = extra[0]['settings']['fragment']
        spec = ','.join(fragment[k] for k in ('length', 'interval', 'packets', 'maxSplit') if k in fragment)
        require(_fragment_settings(spec) == fragment)
        require(extra == [dict(tag=tag, protocol='freedom', settings=dict(fragment=fragment))])
    require(_xray_node(outbound, {}).get('outbound') == outbound)


def server_signature(node):
    # Android hashes the outbound without its tag. macOS includes the source
    # metadata in server IDs. Never match credentials by display name or host.
    if not node or node.get('unsupported') or not node.get('outbound'):
        return None
    outbound = dict(node['outbound'])
    outbound.pop('tag', None)
    canonical = json.dumps([outbound, node.get('additional_outbounds') or []],
                           separators=(',', ':'), sort_keys=True)
    return hashlib.sha256(canonical.encode()).digest()


def bind_config(c, template, before, after):
    controls = index(c['servers'])
    c.update(copy.deepcopy(template), id=c['id'])
    signatures = {}
    if any(n['id'] not in controls for n in c['servers']):
        for k, row in controls.items():
            sig = server_signature(before.get(k))
            if sig:
                signatures[sig] = row if sig not in signatures else None
    for n in c['servers']:
        previous = controls.get(n['id'])
        if previous is None and signatures:
            previous = signatures.get(server_signature(after.get(n['id'])))
        if previous:
            n.update(enabled=previous['enabled'], priority=previous['priority'])


def read_source(row, payload):
    # Reuse the normal endpoint and server validators without consuming a
    # profile slot. Only connection material belongs to the standalone source.
    kind = row['type']
    name = label(row['name'])
    require(name and kind in ('subscription', 'openvpn', 'wireguard', 'ssh', 'bypass'))
    configs = sequence(row.get('configs', []), 1)
    require(len(configs) == int(kind in ('subscription', 'openvpn')))
    spec = dict(id='validate', type=kind, configs=configs, custom=row.get('custom'))
    validated = validate_state(dict(version=2, profiles=[spec, GENERAL]))['profiles'][0]
    item = dict(type=kind, kind=kind, name=name)
    if configs:
        c = validated['configs'][0]
        cid = c['id']
        require(configs[0]['kind'] == c['kind'])
        servers = [dict(id=n['id'], name=n['name'], type=n['type'], priority=0, enabled=True)
                   for n in c['servers']]
        item.update(kind=c['kind'], config=dict(id=cid, kind=c['kind'], filename=c['filename'],
                    sourceLabel=c['sourceLabel'], servers=servers))
        if kind == 'openvpn':
            bundle = mapping(payload['bundles'][cid])
            mapping(bundle['files'])
            if 'routeMetadata' in bundle:
                work_route_metadata(bundle['routeMetadata'])
        elif c['kind'] == 'url':
            item['url'] = payload['sources'][cid]
            _validated_url(item['url'])
        elif c['kind'] == 'vless':
            item['url'] = single_vless(payload['sources'][cid])
            require(len(servers) == 1)
        else:
            require(servers and cid not in payload['sources'])
    elif kind == 'bypass':
        item.update(custom={}, key=None)
    else:
        key = payload['keys'][row['id']]
        require(len(base64.b64decode(key, validate=True)) == 32)
        item.update(custom=dict(validated['custom'], all=False), key=key)
        if kind == 'wireguard' and 'hvpnAndroidWireGuard' in row:
            peer = wireguard_profile(row['hvpnAndroidWireGuard'])
            require(peer['key'] == key and peer['custom'] == item['custom'])
            item['peer'] = peer['peer']
    return item


def plan(store, library, payload, peers=None, imported=None, menu=None):
    """Merge by default. Only explicitly resolved targets may be replaced."""
    profile_targets = menu.links('p') if menu else {}
    route_targets = menu.links('r') if menu else {}
    source_targets = menu.links('s') if menu else {}
    require(payload['version'] == 1)
    geo = sequence(payload['geo'], 200)
    profiles = sequence(payload['profiles'], 40)
    routes = sequence(payload['routes'], 1000)
    entries = index(sequence(payload.get('library', []), 4000))
    require(entries or profiles or routes or geo or 'settings' in payload or 'databases' in payload)
    originals_by_id = index(profiles)
    has_general = 'general' in originals_by_id
    if peers is None:
        peers = {}
    incoming = validate_state(dict(version=2, geoCatalog=geo, settings=payload.get('settings', {}),
                                  profiles=profiles if has_general else profiles + [GENERAL]))
    state = copy.deepcopy(store.state)
    lib = copy.deepcopy(library)
    if 'settings' in payload:
        state['settings'] = incoming['settings']
    geo_map = {}
    local_geo = index(state['geoCatalog'])
    for g in incoming['geoCatalog']:
        old = g['id']
        match = next((row for row in local_geo.values()
                      if all(g[k] == row[k] for k in ('kind', 'code', 'sourceUrl'))), None)
        if match:
            geo_map[old] = match['id']
        else:
            if old in local_geo:
                g['id'] = new_id('geo')
            geo_map[old] = g['id']
            state['geoCatalog'].append(g)
            local_geo[g['id']] = g
    route_map = route_targets.copy()
    existing = index(lib['profiles'])
    route_names = {r['name'] for r in existing.values()}
    for old, row in index(routes).items():
        name = label(row['name'], 100)
        require(not any(127 <= ord(c) <= 159 for c in name))
        require(name and re.fullmatch(r'route-[A-Za-z0-9_-]{1,96}', old) and len(name.encode('utf-16-le')) <= 200)
        rules = validate_routing(row['routing'], 'subscription', geo_map)
        require(all(v and len(v.encode('utf-16-le')) <= 1024 and not any(127 <= ord(c) <= 159 for c in v)
                    for k in ACTIONS for v in rules[k]))
        move_geo(rules, geo_map)
        if old in route_targets:
            target = existing[route_targets[old]]
            target.update(name=name, routing=rules)
            route_names.add(name)
            continue
        if not menu and existing.get(old) == dict(id=old, name=name, routing=rules):
            route_map[old] = old
            continue
        rid = new_id('route') if old in existing or menu else old
        route_map[old] = rid
        name = copy_name(name, route_names, 100)
        route_names.add(name)
        require(len(name.encode('utf-16-le')) <= 200)
        lib['profiles'].append(dict(id=rid, name=name, routing=rules))
    if lib != library:
        lib['revision'] += 1
    originals = index(state['profiles'])
    names = {p['name'] for p in originals.values()}
    resolved_rules = index(lib['profiles'])
    for p in state['profiles']:
        rid = p.get('routingProfileId')
        if rid in route_targets.values():
            p['routing'] = copy.deepcopy(resolved_rules[rid]['routing'])
    # Only local matches from the reviewed catalog can reuse an existing ID.
    links = source_targets.copy()
    for sid in entries:
        links.setdefault(sid, new_id('src'))
    managed = set(links.values()) if menu else set()
    def local_link(row, field):
        if row.get(field):
            row[field] = links.setdefault(row[field], new_id('src'))
    config_ids = {c['id'] for p in state['profiles'] for c in p['configs']}
    config_ids.update(store.imports)
    config_ids.update(store.sources)
    keys, sources, bundles, nodes = {}, {}, {}, {}

    def read_nodes(servers, retain=True):
        for server in servers:
            sid = server['id']
            if sid in nodes:
                continue
            node = mapping(payload['nodes'][sid])
            require(node['id'] == sid)
            if not node.get('unsupported'):
                check_node(node)
            if sid in store.nodes:
                require(all(store.nodes[sid].get(k) == node.get(k) for k in
                            ('outbound', 'additional_outbounds', 'unsupported')))
            elif retain:
                nodes[sid] = node

    conflicts = 0
    if hasattr(menu, 'sync_links'):
        menu.sync_links.update({'s:'+k: v for k,v in links.items()})
        menu.sync_links.update({'r:'+k: v for k,v in route_map.items()})
    for p in incoming['profiles'][:-1]:
        pid = p['id']
        if pid in profile_targets:
            p['id'] = profile_targets[pid]
        elif pid in originals or pid in store.customKeys or p['name'] in names or (menu and 'p:'+pid in menu.targets):
            conflicts += 1
            p['id'] = new_id('profile')
            p['name'] = copy_name(p['name'], names, 80)
        names.add(p['name'])
        if hasattr(menu, 'sync_links'):
            menu.sync_links['p:'+pid] = p['id']
        if p['type'] in ('ssh', 'wireguard') and not menu:
            key = payload['keys'][pid]
            require(len(base64.b64decode(key, validate=True)) == 32)
            keys[p['id']] = key
        for k in ('routing', 'customRouting'):
            if k in p:
                move_geo(p[k], geo_map)
        if p.get('routingProfileId'):
            p['routingProfileId'] = route_map[p['routingProfileId']]
            if menu:
                p['routing'] = copy.deepcopy(resolved_rules[p['routingProfileId']]['routing'])
        local_link(p,'customSourceId')
        if not menu and p['type'] == 'wireguard' and 'hvpnAndroidWireGuard' in originals_by_id[pid]:
            data = wireguard_profile(originals_by_id[pid]['hvpnAndroidWireGuard'])
            require(data['key'] == keys[p['id']])
            require(data['custom'] == dict(p['custom'], all=False))
            sid = p.setdefault('customSourceId', new_id('src'))
            require(peers.setdefault(sid, data['peer']) == data['peer'])
        for row in p['archive']:
            local_link(row,'sourceId')
        for c in p['configs']:
            local_link(c,'sourceId')
            cid = c['id']
            if cid in config_ids:
                c['id'] = new_id('config')
            config_ids.add(c['id'])
            if c.get('sourceId') in managed:
                continue
            if cid in payload['sources']:
                require(p['type'] == 'subscription')
                sources[c['id']] = payload['sources'][cid]
            if cid in payload['bundles']:
                require(p['type'] == 'openvpn')
                bundles[c['id']] = payload['bundles'][cid]
            elif p['type'] == 'openvpn':
                require(not c.get('enabled', True))
        for config in p['configs'] + [{'servers': p['archive']}]:
            if config.get('sourceId') not in managed:
                read_nodes(config['servers'])
        if pid in profile_targets:
            position = state['profiles'].index(originals[p['id']])
            state['profiles'][position] = p
        else:
            state['profiles'].insert(-1, p)
    # A source selected together with its profile is stored once. Standalone
    # imports get fresh local IDs even when the file came from this machine.
    bound = {c['sourceId']: p['type'] for p in state['profiles'] for c in p['configs'] if c.get('sourceId')}
    bound.update({p['customSourceId']: p['type'] for p in state['profiles'] if p.get('customSourceId')})
    existing_urls = {v['url'] for v in store.library.values() if v.get('url')}
    additions, source_configs = {}, set()
    source_names = {v['name'] for v in store.library.values()}
    for original, row in entries.items():
        sid = links.setdefault(original, new_id('src'))
        item = read_source(row, payload)
        if menu and original not in source_targets:
            item['name'] = copy_name(item['name'], source_names, 80)
        source_names.add(item['name'])
        duplicate = not menu and item.get('url') in existing_urls
        if 'config' in item:
            cid = item['config']['id']
            require(cid not in source_configs)
            source_configs.add(cid)
            read_nodes(item['config']['servers'], retain=not duplicate and (menu is not None or sid not in bound))
        if duplicate:
            continue
        if item.get('url'):
            existing_urls.add(item['url'])
        if not menu and sid in bound:
            require(item['type'] == bound[sid])
            # sync() rebuilds active entries from the validated bindings.
            item = dict(name=item['name'])
        elif 'config' in item:
            if item['type'] == 'openvpn':
                bundles[sid] = payload['bundles'][cid]
            item['config']['id'] = sid
        additions[sid] = item
    if menu:
        # Project the canonical source onto every binding, including profiles
        # outside this archive. IDs, local filters and server policy stay local.
        for p in state['profiles']:
            sid = p.get('customSourceId')
            from_file = p is not originals.get(p['id'])
            if sid in additions or (from_file and sid in managed):
                item = additions.get(sid) or store.library[sid]
                require(item['type'] == p['type'])
                if p['type'] in ('wireguard', 'ssh'):
                    p['custom'] = dict(item['custom'], all=p['custom']['all'])
                    keys[p['id']] = item['key']
            for c in p['configs']:
                sid = c.get('sourceId')
                if sid not in managed or (not from_file and sid not in additions):
                    continue
                item = additions.get(sid) or store.library[sid]
                require(item['type'] == p['type'])
                bind_config(c, item['config'], payload['nodes'] if from_file else store.nodes,
                            payload['nodes'] if sid in additions else store.nodes)
                if item.get('url'):
                    sources[c['id']] = item['url']
    require(len(set(store.nodes) | set(nodes)) <= 20000)
    if imported is not None:
        imported.update(additions)
    if has_general:
        add = incoming['profiles'][-1]
        move_geo(add['routing'], geo_map)
        target = state['profiles'][-1]
        for a, b in [(target['routing'], add['routing']), (target['routing']['geo'], add['routing']['geo'])]:
            a['block'] = list(dict.fromkeys(a['block'] + b['block']))
        target['icon'] = add['icon']
        target['autoConnect'] = add['autoConnect']
        urls = {site['url'] for site in target['accessChecks']}
        ids = {site['id'] for site in target['accessChecks']}
        for site in add['accessChecks']:
            if site['url'] not in urls:
                if site['id'] in ids:
                    site['id'] = new_id('site')
                target['accessChecks'].append(site)
                ids.add(site['id'])
    require(len(json.dumps(lib).encode()) <= MAX_TRANSFER)
    state = validate_state(state)
    summary = dict(sourceCount=len(entries), newSources=len(additions.keys() - store.library.keys()),
                   replaced=menu.replaced if menu else 0,
                   profiles=len(profiles)-int(has_general), copies=conflicts, general=has_general,
                   configs=sum(len(p['configs']) for p in incoming['profiles']),
                   routes=len(routes), newRoutes=len(lib['profiles'])-len(library['profiles']),
                   geo=len(geo), newGeo=len(state['geoCatalog'])-len(store.state['geoCatalog']),
                   settings='settings' in payload, databases='databases' in payload,
                   auto=sum(p['autoConnect'] for p in incoming['profiles']))
    return state, lib, keys, sources, bundles, nodes, summary


def restore_bundle(stage, bundle):
    files = mapping(bundle['files'])
    require(1 <= len(files) <= 101)
    raw = {name: base64.b64decode(data, validate=True) for name, data in files.items()}
    require(sum(map(len, raw.values())) <= 32 << 20)
    # The callback never opens an archive-specified path.
    profile, creds, meta = normalize_profile(raw.pop('profile.ovpn'), raw.__getitem__)
    require(creds == raw)
    folder = stage / new_id('bundle')
    folder.mkdir(mode=0o700)
    private_write(folder / 'profile.ovpn', profile)
    for name, contents in creds.items():
        private_write(folder / name, contents)
    if 'routeMetadata' in bundle:
        meta.update(work_route_metadata({**meta, **mapping(bundle['routeMetadata'])}))
    private_json(folder / 'manifest.json', meta)
    return dict(folder=folder.name, selected_file='profile.ovpn', route_metadata=work_route_metadata(meta),
                file_rules_imported=True, server_rules_imported=bundle.get('pushed') is True)


def restore(store, library, file, payload, validator, menu=None):
    peers = {}
    imported = {}
    state, lib, keys, sources, bundles, nodes, summary = plan(store, library, payload, peers, imported, menu)
    root = store.directory
    with tempfile.TemporaryDirectory(dir=root) as tmp, ExitStack() as changes:
        stage = Path(tmp)
        refs = {cid: restore_bundle(stage, data) for cid, data in bundles.items()}
        active_refs = refs.copy()
        for sid, item in imported.items():
            if item.get('type') == 'openvpn':
                item['bundle'] = active_refs.pop(sid)
                item['bundle']['server_rules_imported'] = False
        if menu:
            reused = set(menu.links('s').values())
            for p in state['profiles']:
                for c in p['configs']:
                    sid = c.get('sourceId')
                    if p['type'] == 'openvpn' and (sid in imported or (sid in reused and c['id'] not in store.imports)):
                        item = imported.get(sid) or store.library[sid]
                        ref = copy.deepcopy(item['bundle'])
                        ref['folder'] = Path(ref['folder']).name
                        active_refs[c['id']] = ref
        # Reuse the normal private store validator before publishing any changes.
        private_json(stage/'store.json', dict(revision=0, state=state, imports=active_refs, nodes=nodes,
                                             customKeys={**store.customKeys, **keys}, sources=sources))
        HvpnStore(stage, readonly=True)
        if 'databases' in payload:
            files = mapping(payload['databases'])
            require(set(files) == set(FILES))
            updater = GeoDataUpdater(validator, stage/'geodata',
                downloader=lambda url: base64.b64decode(files[url.rsplit('/',1)[-1]], validate=True))
            updater.refresh(state['geoCatalog'])
        store.state = state
        if menu:
            # Drop obsolete binding credentials only. A detached library
            # entry still owns its private snapshot after the last user leaves.
            configs = {c['id']: c for p in state['profiles'] for c in p['configs']}
            store.sources = {k:v for k,v in store.sources.items() if k in configs and configs[k]['kind'] in ('url','vless')}
            store.imports = {k:v for k,v in store.imports.items() if k in configs}
            key_ids = {p['id'] for p in state['profiles'] if p['type'] in ('ssh','wireguard')}
            store.customKeys = {k:v for k,v in store.customKeys.items() if k in key_ids}
            for ref in active_refs.values():
                ref['folder'] = str(root / ref['folder'])
        store.sources.update(sources)
        store.nodes.update(nodes)
        store.imports.update(active_refs)
        store.library.update(imported)
        store.customKeys.update(keys)
        for sid, peer in peers.items():
            store.library.setdefault(sid, {})['peer'] = peer
        store.revision += 1
        require(len(json.dumps(store._snapshot()).encode()) <= 64 << 20)
        backups = []
        def publish(path, value):
            # Keep the old inode on its own filesystem until store.json commits.
            # Restoration must work even if the write failed for lack of space.
            if path.exists():
                require(path.resolve() == path and path.is_file())
                backup = path.with_name(new_id('.previous'))
                os.link(path, backup, follow_symlinks=False)
                backups.append(backup)
                def rollback():
                    os.replace(backup, path)
                    # A failed publish can leave both links on the same inode.
                    backup.unlink(missing_ok=True)
                changes.callback(rollback)
            else:
                changes.callback(path.unlink, missing_ok=True)
            private_json(path, value)

        for ref in refs.values():
            target = root / ref['folder']
            (stage / target.name).rename(target)
            changes.callback(shutil.rmtree, target, ignore_errors=True)
        if 'databases' in payload:
            base = root / 'geodata'
            target = base / 'versions' / updater.metadata['version']
            require(target.resolve() == target)
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if not target.exists():
                (stage/'geodata'/'versions'/target.name).rename(target)
                changes.callback(shutil.rmtree, target, ignore_errors=True)
            else:
                for name in FILES:
                    require(hashlib.sha256(_read_regular(target/name, MAX_FILE)).hexdigest()
                            == updater.metadata['files'][name]['sha256'])
            publish(base/'status.json', updater.metadata)
        if lib != library:
            publish(file, lib)
        store.save()
        changes.pop_all()
        for path in backups:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                pass  # Already committed. Keep a private backup on cleanup failure.
        return summary


def run(store, editor, file):
    require(file.resolve() == file)
    library = json.loads(_read_regular(file, MAX_TRANSFER)) if file.exists() else dict(revision=0, profiles=[])
    stream = sys.stdin.buffer
    header = json.loads(stream.readline(2 << 20))
    op = header['op']
    if op in ('syncRows','syncExport','syncInstall'):
        import catalog_sync
        if op == 'syncRows':
            result = catalog_sync.rows(store, library)
        elif op == 'syncExport':
            result = catalog_sync.export(store, library, header['policy'])
        else:
            raw = stream.read(MAX_TRANSFER + 1)
            require(len(raw) <= MAX_TRANSFER)
            with editor() as writable:
                require(writable.revision == store.revision)
                result = catalog_sync.install(writable, library, file, json.loads(raw), header['links'])
    elif op == 'export':
        result = package(store, library, header['choice'])
    else:
        raw = stream.read(MAX_TRANSFER + 1)
        require(len(raw) <= MAX_TRANSFER)
        payload = json.loads(raw)
        from import_menu import ImportMenu
        if op == 'options':
            menu = ImportMenu(store, library, payload)
            result = dict(rows=list(menu.rows.values()), revision=store.revision, libraryRevision=library['revision'])
        elif op == 'inspect':
            menu = None
            if 'choice' in header:
                require(header['revision'] == store.revision and header['libraryRevision'] == library['revision'])
                menu = ImportMenu(store, library, payload)
                payload = menu.select(header['choice'])
            result = plan(store, library, payload, menu=menu)[-1]
            result.update(revision=store.revision, libraryRevision=library['revision'])
        else:
            require(op == 'commit' and header['libraryRevision'] == library['revision'])
            with editor() as writable:
                require(writable.revision == header['revision'])
                menu = None
                if 'choice' in header:
                    menu = ImportMenu(writable, library, payload)
                    payload = menu.select(header['choice'])
                result = restore(writable, library, file, payload,
                                 Path('/Library/PrivilegedHelperTools/ru.hvpn.desktop'), menu)
    data = json.dumps(result, sort_keys=op == "syncExport", ensure_ascii=False, allow_nan=False, separators=(',', ':')).encode()
    if len(data) > MAX_TRANSFER:
        sys.exit(2)
    sys.stdout.buffer.write(data)
