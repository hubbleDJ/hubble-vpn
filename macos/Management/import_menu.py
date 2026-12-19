"""Selectable archive contents and conflict targets for the native import dialog."""
import hashlib
import json
from pathlib import Path
import re

from h_vpn_store import ident, label, mapping, sequence
from source_library import stable
from subscriptions import _url_private_values
from subscription_catalog import _safe_name
from transfer import require, dependencies, index, read_source, server_signature, dump_bundle


def same_name(name, rows):
    matches = [k for k, v in rows.items() if v['name'].strip().casefold() == name.strip().casefold()]
    return matches[0] if len(matches) == 1 else None


def file_digest(bundle):
    raw = json.dumps(bundle['files'], sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(raw.encode()).digest()


def source_match(sid, item, store, payload, file_cache):
    catalog = store.library
    candidates = {k: v for k, v in catalog.items() if v['kind'] == item['kind']}
    by_name = same_name(item['name'], candidates)
    if sid in candidates:
        return sid
    if item.get('url'):
        matches = [k for k, v in candidates.items() if v.get('url') == item['url']]
    elif item['kind'] == 'static':
        def servers(v, nodes):
            return {server_signature(nodes.get(n['id'])) or n['id'] for n in v['config']['servers']}
        ids = servers(item, payload['nodes'])
        matches = [k for k, v in candidates.items() if servers(v, store.nodes) == ids]
    elif item['kind'] == 'file':
        # The desktop and Android converters assign new IDs. Match a renamed
        # bundle only if both its profile and all credential files agree.
        if by_name:
            return by_name
        digest = file_digest(payload['bundles'][item['config']['id']])
        for k, v in candidates.items():
            if k in file_cache:
                continue
            ref = v['bundle']
            path = Path(ref['folder']).name
            require(re.fullmatch(r'bundle-[a-f0-9]{24}', path))
            try:
                file_cache[k] = file_digest(dump_bundle(dict(ref, folder=str(store.directory / path))))
            except (OSError, ValueError):
                file_cache[k] = None
        matches = [k for k in candidates if file_cache[k] == digest]
    elif item.get('key'):
        matches = [k for k, v in candidates.items() if v.get('key') == item['key']]
    else:
        matches = []
    return matches[0] if len(matches) == 1 else by_name


def include_embedded_sources(payload):
    # Older archives (and exports with no library section) carry credentials
    # only in bindings. Expose those sources to the same decision process.
    rows = index(sequence(payload.get('library', []), 4000))
    urls = {}
    for p in payload['profiles']:
        kind = p['type']
        if kind in ('wireguard', 'ssh', 'bypass'):
            sid = p.setdefault('customSourceId', stable(kind, p['id']))
            if sid not in rows:
                rows[sid] = dict(p, id=sid)
                if kind != 'bypass':
                    require(sid not in payload['keys'])
                    payload['keys'][sid] = payload['keys'][p['id']]
        for c in p.get('configs', []):
            cid = c['id']
            url = payload['sources'].get(cid)
            if not (url or cid in payload['bundles'] or c.get('servers')):
                continue
            legacy = not c.get('sourceId')
            sid = c.setdefault('sourceId', stable(kind, cid))
            if url and legacy:
                # Deduplicate legacy bindings that did not have library IDs.
                sid = c['sourceId'] = urls.setdefault(url, sid)
            if sid not in rows:
                cfg = dict(c, kind=c.get('kind', 'file' if kind == 'openvpn' else 'url'))
                rows[sid] = dict(id=sid, type=kind, name=c.get('name') or 'Конфигурация', configs=[cfg])
    payload['library'] = list(rows.values())


class ImportMenu:
    """Only public labels and references leave the helper. Recompute matches
    from the locked catalog on commit, never accept local targets from UI."""
    def __init__(self, store, library, payload):
        require(payload['version'] == 1)
        index(sequence(payload['profiles'], 40))
        include_embedded_sources(payload)
        entries = index(sequence(payload['library'], 4000))
        parts = [part for url in set(payload['sources'].values()) | set(store.sources.values())
                 for part in _url_private_values(url)]
        self.rows = {}
        self.targets = {}
        self.payload = payload

        def add(group, key, name, hint='', needs=(), parent='', target=None, default='copy', users=0):
            require(key not in self.rows)
            row = dict(group=group, id=key, name=_safe_name(label(name, 255), parts, 'объекта'),
                       hint=hint, needs=list(needs), parent=parent)
            if target:
                self.targets[key] = target['id']
                row.update(match=_safe_name(target['name'], parts, 'объекта'),
                           action=default, users=users, target=key[:2]+target['id'])
            self.rows[key] = row

        def geo_refs(rules):
            return ['g:'+k for k in sorted(dependencies(rules))]

        local = index(store.state['profiles'][:-1])
        for p in payload['profiles']:
            pid = ident(p['id'])
            target = local.get(pid) or local.get(same_name(p.get('name', ''), local))
            needs = geo_refs(p.get('customRouting', {}))
            if p.get('routingProfileId'):
                needs.append('r:'+p['routingProfileId'])
            else:
                needs += geo_refs(p.get('routing', {}))
            if p.get('customSourceId'):
                needs.append('s:'+p['customSourceId'])
            add('Профили', 'p:'+pid, p.get('name') or ('Общий' if pid == 'general' else 'Без названия'),
                'Объединить блокировки и проверки' if pid == 'general' else '', needs, target=target if pid != 'general' else None)
            for c in p.get('configs', []):
                ref = 's:'+c.get('sourceId', '')
                add('Профили', 'c:'+ident(c['id']), c.get('name') or 'Конфигурация',
                    needs=[ref] if c.get('sourceId') in entries else [], parent='p:'+pid)
            if p.get('archive'):
                add('Профили', 'a:'+pid, 'Архив серверов', str(len(p['archive'])), parent='p:'+pid)
        types = dict(url='Подписка', vless='VLESS', static='Xray', file='OpenVPN',
                     wireguard='WireGuard', ssh='SSH', bypass='Напрямую')
        file_cache = {}
        for sid, row in entries.items():
            item = read_source(row, payload)
            match = source_match(sid, item, store, payload, file_cache)
            target = dict(store.library[match], id=match) if match else None
            users = sum(p.get('customSourceId') == match or any(c.get('sourceId') == match for c in p['configs'])
                        for p in local.values()) if match else 0
            changed = target and item.get('url') and item['url'] != target.get('url')
            add('Источники', 's:'+sid, item['name'], types[item['kind']], target=target,
                default='copy' if changed else 'skip', users=users)
        routes = index(library['profiles'])
        for rid, row in index(sequence(payload['routes'], 1000)).items():
            target = routes.get(rid) or routes.get(same_name(row['name'], routes))
            users = sum(p.get('routingProfileId') == target['id'] for p in local.values()) if target else 0
            add('Профили маршрутизации', 'r:'+rid, row['name'], needs=geo_refs(row['routing']),
                target=target, default='skip' if target == row else 'copy', users=users)
        for gid, g in index(sequence(payload['geo'], 200)).items():
            add('Геонаборы', 'g:'+gid, g.get('name') or g['code'], g['kind']+' · '+g['code'])
        for key, name in [('settings','Настройки сети'), ('databases','Базы GeoIP и GeoSite')]:
            if key in payload:
                add('Настройки и базы', key, name)
        require(self.rows and all(dep in self.rows for r in self.rows.values() for dep in r['needs']))

    def select(self, choice):
        ids = set(choice['ids'])
        actions = mapping(choice['actions'])
        require(ids <= self.rows.keys() and actions.keys() <= self.targets.keys())
        require(all(v in ('replace','skip','copy') for v in actions.values()))
        self.resolved = {}
        selected = set()
        replaced = set()

        def take(key):
            if key in selected:
                return
            row = self.rows[key]
            if key in self.targets:
                op = actions.get(key, row['action'])
                target = self.targets[key]
                if op == 'skip':
                    if key.startswith(('s:', 'r:')):
                        self.resolved[key] = target
                    return
                if op == 'replace':
                    require((key[:2], target) not in replaced)
                    replaced.add((key[:2], target))
                    self.resolved[key] = target
            selected.add(key)
            for dep in row['needs']:
                take(dep)

        for key in ids:
            if not self.rows[key]['parent']:
                take(key)
        for key in ids:
            if self.rows[key]['parent'] in selected:
                take(key)
        require(selected)
        result = self.payload.copy()
        for field, prefix in [('profiles','p:'), ('routes','r:'), ('library','s:'), ('geo','g:')]:
            result[field] = [r for r in result[field] if prefix+r['id'] in selected]
        for p in result['profiles']:
            p['configs'] = [c for c in p.get('configs', []) if 'c:'+c['id'] in selected]
            if p.get('routingProfileId'):
                # The effective snapshot is derived from the resolved route.
                p['routing'] = {}
            if 'a:'+p['id'] not in selected:
                p['archive'] = []
        for field in ('settings', 'databases'):
            if field not in selected:
                result.pop(field, None)
        self.replaced = len(replaced)
        self.selected = selected
        return result

    def links(self, prefix):
        return {key[2:]: target for key, target in self.resolved.items() if key.startswith(prefix+':')}
