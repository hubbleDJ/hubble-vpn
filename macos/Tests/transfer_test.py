"""Encrypted transfer helper integration with isolated, disposable catalogs."""
import base64
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'Management'))
from h_vpn_store import parse_private_nodes, HvpnStore, HvpnError
from h_vpn_geodata import GeoDataUpdater
from transfer import package, restore

app = Path(__file__).resolve().parents[2] / 'dist/Hvpn.app/Contents/Resources/management.pyz'


class TransferTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name).resolve()
        self.directory = self.home / '.hvpn-desktop'
        self.path = self.directory / 'store.json'
        self.library = self.home / 'routes.json'
        self.env = dict(HOME=str(self.home), HVPN_ROUTING_FILE=str(self.library), LC_CTYPE='UTF-8')
        self.config = dict(revision=7, libraryRevision=2, profiles=['work','home','personal'],
                           configs=['work0','link'], archives=[], routes=[], geo=[], settings=False)
        bundle = self.directory / ('bundle-' + 'a'*24)
        bundle.mkdir(parents=True)
        self.credential = os.urandom(100_000)
        (bundle/'credential-0.bin').write_bytes(self.credential)
        (bundle/'profile.ovpn').write_bytes(b'client\nremote vpn.invalid\nca credential-0.bin\nauth-user-pass\nauth-nocache\n')
        self.key = base64.b64encode(os.urandom(32)).decode()
        rules = dict(proxy=['domain_suffix:example.org'], ignore=[], block=[],
                     geo=dict(proxy=['geo-a'],ignore=[],block=[]))
        self.library.write_text(json.dumps(dict(revision=2, profiles=[dict(id='route-a',name='Test',routing=rules)])))
        profiles = [dict(id='work', type='openvpn', name='Work', configs=[dict(id='work0')]),
                    dict(id='home',type='wireguard',name='Home',custom=dict(host='vpn.invalid',port=51820,
                        key=base64.b64encode(os.urandom(32)).decode(),ip='10.0.0.2',dns='10.0.0.1')),
                    dict(id='personal',type='subscription',name='Personal',routing=rules,customRouting={},
                         routingProfileId='route-a',configs=[dict(id='link',servers=[dict(id='node-a',priority=5)]),
                                                            dict(id='skip')]),
                    dict(id='general',type='direct',routing=dict(block=['example.net']),autoConnect=True,
                         accessChecks=[dict(id='site',url='https://example.org/')])]
        state = dict(version=2,profiles=profiles,geoCatalog=[dict(id='geo-a',kind='geoip',code='ru')])
        self.path.write_text(json.dumps(dict(state=state,revision=7,customKeys={'home':self.key},
            imports={'work0':dict(folder=bundle.name,selected_file='profile.ovpn')},
            nodes={'node-a':dict(id='node-a',unsupported=True)},sources=dict(link='https://example.org/list',skip='https://example.org/excluded'))))

    def transfer(self, op, payload=None, fail=False, **kwargs):
        body = json.dumps(dict(op=op, **kwargs)).encode()+b'\n'
        if payload is not None:
            body += json.dumps(payload).encode()
        proc = subprocess.run(['/usr/bin/python3','-IBS',str(app),'--transfer'], env=self.env,
                              input=body, capture_output=True, timeout=10)
        self.assertFalse(proc.stderr)
        if fail:
            self.assertNotEqual(proc.returncode,0)
            self.assertFalse(proc.stdout)
        else:
            self.assertEqual(proc.returncode,0)
            return json.loads(proc.stdout)

    def test_device_sync_choices_and_updates(self):
        rows = self.transfer('syncRows')
        self.assertNotIn('https://', json.dumps(rows))
        work = next(row for row in rows if row['id']=='p:work')
        self.assertTrue(work['needs'])
        phone = self.transfer('syncExport',policy=dict(mode='all',ids=[]))
        self.assertTrue(phone['bundles'])
        tv = dict(mode='except',ids=['p:work'],protected=work['needs'])
        data = self.transfer('syncExport',policy=tv)
        self.assertEqual(data,self.transfer('syncExport',policy=tv))
        self.assertNotIn('work',[p['id'] for p in data['profiles']])
        self.assertFalse(data['bundles'])
        self.assertFalse(set(work['needs']) & {'s:'+s['id'] for s in data['library']})
        self.transfer('syncExport',policy=dict(mode='except',ids=['p:missing']),fail=True)
        picked = self.transfer('syncExport',policy=dict(mode='only',ids=['p:personal']))
        self.assertEqual([p['id'] for p in picked['profiles']],['personal'])
        self.assertNotIn('settings',picked)
        self.assertFalse(picked['keys'] or picked['bundles'])
        self.assertEqual([r['id'] for r in picked['routes']],['route-a'])
        self.assertEqual([g['id'] for g in picked['geo']],['geo-a'])
        office=dict(name='Office',ssid='Example')
        other=dict(name='Other',mac='02:12:34:56:78:90')
        filters=[office,dict(other,exclude=True)]
        picked['profiles'][0].update(id='foreign',syncOrigin='stable',networkFilters=filters)
        links=self.transfer('syncInstall',picked,links={})
        self.assertEqual(links['p:stable'],'personal')
        picked['profiles'][0].update(id='another',name='Renamed')
        self.transfer('syncInstall',picked,links=links)
        store=HvpnStore(self.directory)
        self.assertEqual(store.profile('personal')['name'],'Renamed')
        self.assertEqual(store.profile('personal')['networkFilters'],filters)
        self.assertEqual(store.state['knownNetworks'],[office,other])
        reexport=self.transfer('syncExport',policy=dict(mode='only',ids=['p:personal']))
        self.assertEqual(reexport['profiles'][0]['networkFilters'],filters)
        self.assertNotIn('knownNetworks',reexport)
        self.assertEqual(len(store.state['profiles']),4)
        self.assertTrue(store.profile('work'))

    def selected_import(self, data, ids, actions):
        options = self.transfer('options', data)
        self.assertNotIn(self.key, json.dumps(options))
        self.assertNotIn('https://', json.dumps(options))
        rows = {r['id']: r for r in options.pop('rows')}
        self.assertTrue(all(rows[key].get('action') for key in actions))
        options['choice'] = dict(ids=ids, actions=actions)
        summary = self.transfer('inspect', data, **options)
        self.assertEqual(self.transfer('commit', data, **options)['replaced'], summary['replaced'])
        return HvpnStore(self.directory)

    def test_select_profile_replace_and_reuse_local_source_and_rules(self):
        data = self.transfer('export', choice=dict(self.config, settings=True))
        sid = data['profiles'][2]['configs'][0]['sourceId']
        data['profiles'][2].update(description='Updated', id='foreign')
        data['sources']['link'] = 'https://example.org/different'
        data['settings']['switchThresholdMs'] = 999
        data['routes'][0]['routing']['proxy'] = ['example.com']
        old = HvpnStore(self.directory)
        new = self.selected_import(data, ['p:foreign','c:link'], {
            'p:foreign':'replace', 's:'+sid:'skip', 'r:route-a':'skip'})
        self.assertEqual([p['id'] for p in new.state['profiles']], ['work','home','personal','general'])
        self.assertEqual(old.state['settings'], new.state['settings'])
        p = new.profile('personal')
        self.assertEqual(p['description'],'Updated')
        self.assertEqual(p['routing'], old.profile('personal')['routing'])
        self.assertEqual(len(p['configs']), 1)
        self.assertEqual(p['configs'][0]['sourceId'], sid)
        self.assertEqual(new.sources[p['configs'][0]['id']],old.sources['link'])
        self.assertNotIn('skip', new.sources)
        self.assertEqual(new.library.keys(),old.library.keys())
        self.assertEqual(new.profile('work'),old.profile('work'))

    def test_selected_copies_stay_independent_after_reload(self):
        data = self.transfer('export', choice=self.config)
        sid = data['profiles'][2]['configs'][0]['sourceId']
        new = self.selected_import(data, ['p:work','c:work0','p:personal','c:link'],
            {'p:personal':'copy','p:work':'skip','s:'+sid:'copy','r:route-a':'copy'})
        self.assertEqual(len(new.state['profiles']),5)
        p = new.state['profiles'][-2]
        self.assertNotEqual(p['routingProfileId'],'route-a')
        self.assertIn('копия',p['name'])
        self.assertNotEqual(p['configs'][0]['sourceId'],sid)
        self.assertEqual(new.sources['link'],new.sources[p['configs'][0]['id']])
        self.assertEqual(len(new.imports),1)
        new.save()
        self.assertEqual(HvpnStore(self.directory).profile(p['id']),p)

    def test_replace_source_only_keeps_bindings_and_filters(self):
        store = HvpnStore(self.directory)
        config = store.profile('personal')['configs'][0]
        sid = config['sourceId']
        config['filters'] = [dict(field='name',value='example',exclude=True)]
        store.copy_profile('personal','second','Second',7)
        data = self.transfer('export', choice=dict(self.config,revision=8,sourceIds=[sid]))
        cid = data['library'][0]['configs'][0]['id']
        data['sources'][cid] = 'https://example.org/new'
        data['library'][0]['name']='New'
        new = self.selected_import(data, ['s:'+sid], {'s:'+sid:'replace'})
        self.assertEqual(new.library[sid]['name'],'New')
        for pid in ('personal','second'):
            c = new.profile(pid)['configs'][0]
            self.assertEqual(c['sourceId'],sid)
            self.assertEqual(c['filters'],config['filters'])
            self.assertEqual(c['servers'][0]['priority'],5)
            self.assertTrue(new.sources[c['id']].endswith('/new'))

    def test_renamed_openvpn_match_includes_credentials(self):
        data = self.transfer('export', choice=dict(self.config, profiles=['work'], configs=['work0']))
        c = data['profiles'][0]['configs'][0]
        c.update(sourceId='foreign', name='Remote')
        def source():
            rows = self.transfer('options', data)['rows']
            return next(row for row in rows if row['id']=='s:foreign')
        self.assertEqual(source()['action'],'skip')
        changed = base64.b64encode(os.urandom(40)).decode()
        data['bundles']['work0']['files']['credential-0.bin'] = changed
        self.assertNotIn('match',source())

    def test_choice_revisions_and_targets_are_checked(self):
        data = self.transfer('export',choice=self.config)
        original = self.path.read_bytes()
        for rev, actions in [(6,{}),(7,{'p:missing':'replace'}),(7,{'p:home':'unknown'})]:
            self.transfer('commit',data,fail=True,revision=rev,libraryRevision=2,
                          choice=dict(ids=['p:home'],actions=actions))
        self.assertTrue(self.path.read_bytes()==original)

    def test_profile_copy(self):
        store = HvpnStore(self.directory)
        personal = store.profile('personal')
        personal.update(autoConnect=True, icon='lock', description='Test',
                        accessChecks=[dict(id='check-a', url='https://example.org/')],
                        archive=[dict(id='old', enabled=False, priority=3)])
        store.replace_state(store.state, store.revision)
        bridge = app.parents[1] / 'MacOS/hvpnctl'
        body = dict(profileId='personal', newProfileId='copy', name='Личный · копия', revision=store.revision)
        request = dict(Action='panel-preview', Path='/api/hvpn/copy-profile', Local=True, Body=body)
        response = subprocess.run([bridge],input=json.dumps(request).encode(),env=self.env,
                                  capture_output=True,timeout=15,check=True).stdout
        self.assertFalse(self.key.encode() in response or b'example.org/list' in response)
        panel = json.loads(response)['Panel']
        self.assertEqual(panel['status'], 200)
        self.assertTrue(panel['data']['readiness']['profileCopy'])
        self.assertEqual(panel['data']['revision'], store.revision + 1)
        store = HvpnStore(self.directory)
        a, b, general = store.state['profiles'][-3:]
        self.assertEqual((a['id'], b['id'], general['id']), ('personal','copy','general'))
        self.assertTrue(a['autoConnect'] and not b['autoConnect'])
        self.assertEqual(a['routingProfileId'], 'route-a')
        self.assertNotIn('routingProfileId', b)
        self.assertNotIn('customRouting', b)
        for key in ('routing','archive','icon','description','type'):
            self.assertEqual(a[key], b[key])
        self.assertNotEqual(a['accessChecks'][0]['id'], b['accessChecks'][0]['id'])
        self.assertEqual(len(b['configs']), 2)
        for src, dst in zip(a['configs'],b['configs']):
            self.assertNotEqual(src['id'], dst['id'])
            self.assertTrue(store.sources[src['id']] == store.sources[dst['id']])
        b['routing']['proxy'].clear()
        b['configs'][0]['servers'][0]['priority'] = 1
        store.replace_state(store.state,store.revision)
        saved = HvpnStore(self.directory)
        self.assertEqual(saved.profile('copy')['routing']['proxy'], [])
        self.assertTrue(saved.profile('personal')['routing']['proxy'])
        self.assertEqual([saved.profile(pid)['configs'][0]['servers'][0]['priority']
                          for pid in ('personal','copy')], [5,1])

    def test_private_copy(self):
        store = HvpnStore(self.directory)
        store.copy_profile('work','work2','Work 2',7)
        store.copy_profile('home','home2','Home 2',8)
        after = HvpnStore(self.directory)
        self.assertTrue(after.customKeys['home2'] == self.key)
        cid = after.profile('work2')['configs'][0]['id']
        folder = Path(after.imports[cid]['folder'])
        self.assertNotEqual(folder,Path(after.imports['work0']['folder']))
        self.assertTrue((folder/'credential-0.bin').read_bytes() == self.credential)
        self.assertTrue((folder/'profile.ovpn').is_file())

    def test_remove_single_source_keeps_copy_rules_and_other_materials(self):
        store = HvpnStore(self.directory)
        store.copy_profile('personal', 'duplicate', 'Duplicate', 7)
        state = store.public_state()
        personal = next(p for p in state['profiles'] if p['id'] == 'personal')
        personal['configs'].pop(0)
        store.replace_state(state, store.revision)
        store = HvpnStore(self.directory)
        personal = store.profile('personal')
        self.assertEqual([c['id'] for c in personal['configs']], ['skip'])
        self.assertEqual(personal['routingProfileId'], 'route-a')
        self.assertEqual(personal['routing'], store.profile('duplicate')['routing'])
        self.assertEqual([(s['id'], s['enabled']) for s in personal['archive']], [('node-a', False)])
        self.assertNotIn('link', store.sources)
        self.assertIn('skip', store.sources)
        self.assertIn('work0', store.imports)
        for c in store.profile('duplicate')['configs']:
            self.assertIn(c['id'], store.sources)

    def test_remove_last_openvpn_bundle_only_after_matching_revision(self):
        store = HvpnStore(self.directory)
        state = store.public_state()
        next(p for p in state['profiles'] if p['id'] == 'work')['configs'].clear()
        with self.assertRaises(HvpnError):
            store.replace_state(state, store.revision - 1)
        self.assertIn('work0', store.imports)
        store.replace_state(state, store.revision)
        store = HvpnStore(self.directory)
        self.assertNotIn('work0', store.imports)
        self.assertEqual(store.profile('work')['configs'], [])
        self.assertEqual(set(store.sources), {'link', 'skip'})

    def test_copy_rejected_or_rolled_back(self):
        store = HvpnStore(self.directory)
        before = self.path.read_bytes()
        initial = set(self.directory.glob('bundle-*'))
        for args in [('work','test','Copy',6), ('general','test','Copy',7),
                     ('personal','work','Copy',7), ('work','test',' personal ',7),
                     ('missing','test','Copy',7), ('personal','test',' ',7)]:
            with self.assertRaises(HvpnError):
                store.copy_profile(*args)
        with patch('h_vpn_store.MAX_STORE_BYTES', len(before)):
            with self.assertRaises(HvpnError):
                store.copy_profile('personal','test','Test',7)
        with patch('h_vpn_store.private_json',side_effect=OSError):
            with self.assertRaises(HvpnError):
                store.copy_profile('work','test','Test',7)
        self.assertIsNone(store.profile('test'))
        self.assertEqual(store.revision,7)
        self.assertTrue(before == self.path.read_bytes())
        self.assertEqual(set(self.directory.glob('bundle-*')), initial)

    def test_merge(self):
        record = self.transfer('export',choice=self.config)
        self.assertEqual(list(record['sources']),['link'])
        self.assertNotIn('settings', record)
        self.assertEqual((len(record['routes']),len(record['geo'])),(1,1))
        preview = self.transfer('inspect',record)
        self.assertEqual((preview['copies'],preview['newRoutes'],preview['newGeo']),(3,0,0))
        self.assertNotIn('keys',preview)
        self.transfer('commit',record,**preview)
        store = json.loads(self.path.read_bytes())
        work, home, personal, general = store['state']['profiles'][-4:]
        self.assertEqual(general['id'],'general')
        self.assertTrue(store['customKeys'][home['id']]==self.key)
        self.assertEqual(personal['routingProfileId'],'route-a')
        self.assertEqual(len(personal['configs']),1)
        self.assertEqual(personal['configs'][0]['servers'][0]['priority'],5)
        cid=personal['configs'][0]['id']
        self.assertEqual(store['sourceAliases'][cid],'link')
        self.assertNotIn(cid,store['sources'])
        reopened=HvpnStore(self.directory)
        self.assertTrue(reopened.sources[cid]==reopened.sources['link'])
        self.assertEqual(reopened.profile('personal')['configs'][0]['sourceId'],personal['configs'][0]['sourceId'])
        ref = store['imports'][work['configs'][0]['id']]
        self.assertTrue((self.directory/ref['folder']/'credential-0.bin').read_bytes()==self.credential)
        self.transfer('commit',record,fail=True,**preview)

    def test_fresh_catalog(self):
        record = self.transfer('export',choice=dict(self.config,settings=True,profiles=self.config['profiles']+['general']))
        (self.home/'fresh').mkdir()
        self.env.update(HOME=str(self.home/'fresh'),HVPN_ROUTING_FILE=str(self.home/'fresh/library/routes.json'))
        preview = self.transfer('inspect',record)
        self.assertEqual((preview['copies'],preview['newRoutes'],preview['newGeo']),(0,1,1))
        self.transfer('commit',record,**preview)
        after = self.transfer('export',choice=dict(self.config,revision=1,libraryRevision=1))
        self.assertTrue(after['keys']==record['keys'] and after['sources']==record['sources'])
        self.assertEqual(after['routes'],record['routes'])
        general = json.loads((self.home/'fresh/.hvpn-desktop/store.json').read_bytes())['state']['profiles'][-1]
        self.assertTrue(general['autoConnect'] and len(general['accessChecks']) == 1)
        bridge = app.parents[1] / 'MacOS/hvpnctl'
        request = dict(Action='panel-preview', Path='/api/hvpn/reload-catalog', Local=True)
        response = subprocess.run([bridge],input=json.dumps(request).encode(),env=self.env,
                                  capture_output=True,timeout=15,check=True).stdout
        self.assertFalse(self.key.encode() in response or base64.b64encode(self.credential) in response)
        panel = json.loads(response)['Panel']
        self.assertEqual(panel['status'],200)
        self.assertEqual(len(panel['data']['state']['profiles']),4)

    def test_vless(self):
        for option in ('', '&fragment=10-20,1-5,tlshello'):
            uri = 'vless://' + str(uuid.uuid4()) + '@example.org:443?security=tls&type=tcp' + option
            rows = parse_private_nodes(uri.encode())
            state = json.loads(self.path.read_bytes())
            config = state['state']['profiles'][2]['configs'][0]
            config.update(kind='vless',servers=[dict(id=next(iter(rows)))])
            state.update(nodes=rows)
            state['sources']['link'] = uri
            self.path.write_text(json.dumps(state))
            record = self.transfer('export',choice=self.config)
            preview = self.transfer('inspect',record)
            self.transfer('commit',record,**preview)
            self.config['revision'] += 1

    def test_geo_files(self):
        # Minimal protobuf fixtures for Xray's built-in category checks.
        def field(n, data):
            return bytes([n*8+2, len(data)]) + data
        files = {
            'geoip.dat': field(1,field(1,b'RU')+field(2,field(1,bytes([192,0,2,0]))+bytes([16,24]))),
            'geosite.dat': field(1,field(1,b'CATEGORY-RU')+field(2,bytes([8,2])+field(2,b'example.org')))
        }
        engines = Path(__file__).resolve().parents[2] / 'build/engines'
        updater = GeoDataUpdater(engines,self.directory/'geodata',downloader=lambda url:files[url.split('/')[-1]])
        updater.refresh([])
        source = HvpnStore(self.directory,readonly=True)
        library = json.loads(self.library.read_bytes())
        record = package(source,library,dict(self.config,profiles=[],configs=[],databases=True))
        dest = HvpnStore(self.home/'target')
        dest.state = source.state
        dest.customKeys = source.customKeys
        restore(dest,library,self.library,record,engines)
        current = GeoDataUpdater(engines,dest.directory/'geodata').current()
        for name, data in files.items():
            self.assertTrue((Path(current['directory'])/name).read_bytes()==data)

    def test_rollback_after_library_write(self):
        record = self.transfer('export', choice=self.config)
        record['routes'][0]['name'] = 'Second'
        original = self.path.read_bytes(), self.library.read_bytes(), set(self.directory.iterdir())
        store = HvpnStore(self.directory)
        with patch.object(store, 'save', side_effect=OSError('injected')):
            with self.assertRaises(OSError):
                restore(store,json.loads(self.library.read_bytes()),self.library,record,None)
        self.assertTrue(original == (self.path.read_bytes(),self.library.read_bytes(),set(self.directory.iterdir())))

    def test_reject(self):
        initial = self.path.read_bytes(),self.library.read_bytes()
        record = self.transfer('export',choice=self.config)
        preview = self.transfer('inspect',record)
        record['bundles']['work0']['files']['profile.ovpn']=base64.b64encode(b'client\nremote vpn.invalid\nca /etc/passwd\n').decode()
        self.transfer('commit',record,fail=True,**preview)
        self.assertTrue(initial==(self.path.read_bytes(),self.library.read_bytes()))
        self.transfer('export',choice=dict(self.config,revision=6),fail=True)
        self.transfer('export',choice=dict(self.config,profiles=[]),fail=True)


if __name__ == '__main__':
    unittest.main()
