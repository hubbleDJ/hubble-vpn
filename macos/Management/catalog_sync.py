"""Local policy expansion. Never accept peer-supplied export filters or local targets."""
from h_vpn_store import ident
from import_menu import ImportMenu
from transfer import dependencies, package, require, restore
from pathlib import Path


def rows(store, library):
    state = store.public_state()
    result = []

    def add(key, name, group, needs=()):
        result.append(dict(id=key, name=name, group=group, needs=sorted(set(needs))))

    def geo(rules):
        return ['g:'+gid for gid in dependencies(rules)]

    for p in state['profiles']:
        needs = geo(p.get('routing', {})) + geo(p.get('customRouting', {}))
        if p.get('routingProfileId'):
            needs.append('r:'+p['routingProfileId'])
        if p.get('customSourceId'):
            needs.append('s:'+p['customSourceId'])
        for c in p['configs']:
            if c.get('sourceId'):
                needs.append('s:'+c['sourceId'])
        add('p:'+p['id'], p.get('name') or 'Общий', 'Профили', needs)
    for s in state['sourceLibrary']:
        add('s:'+s['id'], s['name'], 'Источники')
    for r in library['profiles']:
        add('r:'+r['id'], r['name'], 'Маршрутизация', geo(r['routing']))
    for g in state['geoCatalog']:
        add('g:'+g['id'], g.get('name') or g['code'], 'Геонаборы')
    add('settings', 'Настройки сети', 'Прочее')
    return result


def selection(items, policy):
    needs = {row['id']: set(row['needs']) for row in items}
    linked = {k for values in needs.values() for k in values}
    require(linked <= needs.keys())
    mode, ids = policy['mode'], set(policy['ids'])
    require(mode in ('all', 'except', 'only'))
    # Missing exclusions cannot silently turn "except Work" into "all".
    if mode == 'except':
        require(ids and ids <= needs.keys())
    chosen = ids.intersection(needs) if mode == 'only' else set(needs)-linked
    if mode == 'except':
        chosen -= ids | set(policy.get('protected', []))
    queue = list(chosen)
    while queue:
        extra = needs[queue.pop()] - chosen
        chosen.update(extra)
        queue.extend(extra)
    return chosen


def export(store, library, policy):
    chosen = selection(rows(store, library), policy)
    profiles = [p for p in store.state['profiles'] if 'p:'+p['id'] in chosen]
    return package(store, library, dict(
        revision=store.revision, libraryRevision=library['revision'], sync=True,
        profiles=[p['id'] for p in profiles],
        configs=[c['id'] for p in profiles for c in p['configs']],
        archives=[p['id'] for p in profiles if p.get('archive')],
        sourceIds=sorted(k[2:] for k in chosen if k.startswith('s:')),
        routes=[k[2:] for k in chosen if k.startswith('r:')],
        geo=[k[2:] for k in chosen if k.startswith('g:')],
        settings='settings' in chosen, databases=policy.get('databases') is True))


def install(store, library, file, payload, previous):
    menu = ImportMenu(store, library, payload)
    origins = {}
    local = {'s': set(store.library), 'r': {r['id'] for r in library['profiles']},
             'p': {p['id'] for p in store.state['profiles'] if p['id'] != 'general'}}
    for prefix, field in [('p','profiles'), ('r','routes'), ('s','library')]:
        for row in payload[field]:
            if prefix == 'p' and row['id'] == 'general':
                continue
            key = prefix+':'+row['id']
            origin = prefix+':'+ident(row.get('syncOrigin', row['id']))
            require(origin not in origins.values())
            origins[key] = origin
            # IDs allocated on a previous successful import survive renames.
            target = previous.get(origin)
            if target in local[prefix]:
                menu.targets[key] = target
                menu.rows[key]['action'] = 'replace'
    selected = menu.select(dict(ids=list(menu.rows), actions={k:'replace' for k in menu.targets}))
    menu.sync_links = {}
    restore(store, library, file, selected,
            Path('/Library/PrivilegedHelperTools/ru.hvpn.desktop'), menu)
    return {origins[k]: v for k,v in menu.sync_links.items() if k in origins}
