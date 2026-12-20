"""Exercise source identity and per-profile policy on an isolated store."""
from pathlib import Path
import base64
import os
import json
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'Management'))
from contextlib import contextmanager
from h_vpn_store import HvpnStore,HvpnError,parse_private_nodes
from source_library import update_subscription


class SourceLibraryTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.s=HvpnStore(self.root)
        self.s.replace_state(dict(version=2,profiles=[
            dict(id='one',name='YouTube',type='subscription',configs=[dict(id='first',name='Primary')]),
            dict(id='two',name='Telegram',type='subscription',configs=[]),
            dict(id='general',type='direct')]),0)
        self.url='https://example.org/'+uuid.uuid4().hex
        self.s.set_source('one','first',self.url)
        self.lines=[f'vless://{uuid.uuid4()}@vpn.example.org:443?security=tls&type=tcp&x-durev-block={tag}#{name}'
                    for tag,name in [('russian','Russia'),('torrent','EU'),('russian','Other')]]
        self.s.refresh('one','first',lambda _: '\n'.join(self.lines).encode())

    def commit(self,state):
        self.s.replace_state(state,self.s.revision)
        self.s=HvpnStore(self.root)

    def test_unbound_crud_refresh_and_rebind(self):
        @contextmanager
        def edit():
            yield HvpnStore(self.root)
        def run(data, lines, refresh=False):
            def fetch(url):
                if lines is None:
                    self.fail("unexpected download")
                return '\n'.join(lines).encode()
            self.s, result = update_subscription(edit, data, refresh, fetch, parse_private_nodes)
            return result
        self.commit(dict(version=2,profiles=[dict(id='general',type='direct')]))
        sid = 'src-' + uuid.uuid4().hex
        url = 'https://feed.example.org/' + uuid.uuid4().hex
        data = dict(configId=sid,create=True,name='Free',url=url)
        self.assertEqual(run(data, self.lines)['serverCount'],3)
        def entry():
            public=HvpnStore(self.root).public_state()
            self.assertNotIn(url.split('/')[-1],json.dumps(public))
            return next(s for s in public['sourceLibrary'] if s['id']==sid)
        self.assertEqual(entry()['users'],[])
        self.assertTrue(all(n['supported'] for n in entry()['servers']))
        self.assertEqual(len(self.s.state['profiles']),1)
        with self.assertRaises(HvpnError):
            run(dict(data,configId='src-duplicate'),None)
        run(dict(configId=sid,name='New'),None)
        self.assertEqual(entry()['name'],'New')
        with self.assertRaises(HvpnError):
            run(dict(configId=sid,name='Bad',url=url+'2'),['invalid'])
        self.assertEqual(entry()['name'],'New')
        self.assertEqual(entry()['count'],3)
        self.assertEqual(run(dict(configId=sid),self.lines[1:],True)['serverCount'],2)
        state=self.s.public_state()
        state['profiles'].insert(0,dict(id='linked',type='subscription',name='Linked',
            configs=[dict(id='attached',name='Custom',sourceId=sid,
            filters=[dict(field='name',value='Russia',exclude=True)])]))
        self.commit(state)
        run(dict(configId=sid,name='Changed',url=url+'3'),self.lines)
        self.assertEqual(entry()['users'],['linked'])
        attached=self.s.profile('linked')['configs'][0]
        self.assertTrue(self.s.sources['attached']==url+'3')
        self.assertEqual(attached['name'],'Custom')
        self.assertTrue(attached['servers'][0]['filtered'])
        self.assertEqual(len(entry()['servers']),3)

    def standalone_sources(self):
        from source_library import create
        self.commit(dict(version=2,profiles=[dict(id='general',type='direct')]))
        def add(kind, **fields):
            create(self.s, dict(configId='src-'+kind, kind=kind, name=kind, **fields))
            self.s=HvpnStore(self.root)
            self.assertEqual(len(self.s.state['profiles']),1)
            self.assertEqual(self.s.library['src-'+kind]['name'],kind)
        add('vless', key=self.lines[0])
        add('static',key='\n'.join(self.lines[1:]))
        raw=b"client\ndev tun\nremote test.invalid 443\nauth-user-pass\nroute 192.0.2.0 255.255.255.0\n"
        add('openvpn',files=[dict(name='test.ovpn',contentBase64=base64.b64encode(raw).decode())],consent=True)
        def secret():
            return base64.b64encode(os.urandom(32)).decode()
        add('ssh',custom=dict(host='test.invalid',port=22,user='user',key='SHA256:'+secret()[:-1]))
        add('bypass')
        key,psk=secret(),secret()
        wg=f'[Interface]\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\nPrivateKey = {key}\n[Peer]\nPublicKey = {secret()}\nEndpoint = example.org:51820\nAllowedIPs = 192.168.1.0/24\nPresharedKey = {psk}'
        add('wireguard',file=wg)
        return key,psk,raw

    def test_local_sources_without_profiles(self):
        key,psk,raw=self.standalone_sources()
        state=self.s.public_state()
        def private(view):
            encoded=json.dumps(view)
            for value in [key,psk,*self.lines,self.lines[0].split('@')[0][8:],raw.decode().splitlines()[2]]:
                self.assertFalse(value in encoded)
        private(state)
        for kind in ['wireguard','ssh','bypass']:
            state['profiles'].insert(0,dict(id=kind,name=kind,type=kind,customSourceId='src-'+kind))
        for index in ['a','b']:
            state['profiles'].insert(0,dict(id=index,name=index,type='subscription',configs=[
                dict(id=index+k,name=k,sourceId='src-'+k) for k in ('vless','static')]))
            state['profiles'].insert(0,dict(id='work'+index,name='work'+index,type='openvpn',configs=[
                dict(id=index+'file',name='office',sourceId='src-openvpn')]))
        self.commit(state)
        private(self.s.public_state())
        for index in ['a','b']:
            self.assertIn('192.0.2.0/24',self.s.profile('work'+index)['routing']['proxy'])
            self.assertEqual(len(self.s.profile(index)['configs'][1]['servers']),2)
            self.assertEqual(self.s.profile(index)['configs'][1]['kind'],'static')
            self.assertTrue(self.s.sources[index+'vless']==self.lines[0])
        self.assertTrue(self.s.customKeys['wireguard']==key)
        self.assertTrue(self.s.library['src-wireguard']['peer']['psk']==psk)
        self.assertIn('ip_cidr:192.168.1.0/24',self.s.profile('wireguard')['routing']['proxy'])
        self.commit(dict(version=2,profiles=[dict(id='general',type='direct')]))
        self.assertTrue(self.s.library['src-wireguard']['key']==key)
        self.assertEqual(len(self.s.library['src-static']['config']['servers']),2)
        self.assertTrue((self.root/self.s.library['src-openvpn']['bundle']['folder']/'profile.ovpn').is_file())

    def test_export_detached_and_shared(self):
        from transfer import package, restore, plan
        self.standalone_sources()
        catalog=dict(revision=0,profiles=[])
        choice=dict(revision=self.s.revision,libraryRevision=0,profiles=[],configs=[],
                    archives=[],routes=[],geo=[],settings=False,sourceIds=['src-openvpn'])
        doc=package(self.s,catalog,choice)
        self.assertFalse(any(doc[key] for key in ('profiles','sources','keys','nodes','routes','geo')))
        self.assertEqual(len(doc['bundles']),1)
        self.assertNotIn(str(self.root),json.dumps(doc))
        target=HvpnStore(self.root/'restore')
        target.replace_state(dict(version=2,profiles=[dict(id='general',type='direct')]),0)
        self.assertEqual(plan(target,catalog,doc)[-1]['sourceCount'],1)
        self.assertFalse(target.library)
        restore(target,catalog,self.root/'routes.json',doc,None)
        target=HvpnStore(target.directory)
        self.assertEqual(len(target.library),1)
        self.assertFalse(target.imports)
        source=next(iter(target.library))
        self.assertNotEqual(source,'src-openvpn')
        state=target.public_state()
        state['profiles'].insert(0,dict(id='office',name='Office',type='openvpn',configs=[
            dict(id='test',name='test',sourceId=source)]))
        target.replace_state(state,target.revision)
        self.assertIn('192.0.2.0/24',target.profile('office')['routing']['proxy'])
        with self.assertRaises((ValueError,KeyError,HvpnError)):
            package(self.s,catalog,dict(choice,sourceIds=['src-missing']))
        doc['library']*=2
        with self.assertRaises(ValueError):
            plan(target,catalog,doc)

    def test_transfer_bound_and_unbound_do_not_duplicate_or_leak_policy(self):
        from transfer import package, restore
        catalog=dict(revision=0,profiles=[])
        state=self.s.public_state()
        config=state['profiles'][0]['configs'][0]
        sid=config['sourceId']
        config.update(enabled=False,filters=[dict(field='name',value='EU',exclude=False)])
        config['servers'][0].update(priority=7,enabled=False)
        self.commit(state)
        choice=dict(revision=self.s.revision,libraryRevision=0,profiles=['one'],configs=['first'],
                    archives=[],routes=[],geo=[],settings=False,sourceIds=[sid])
        doc=package(self.s,catalog,choice)
        self.assertEqual(len(doc['sources']),1)
        target=HvpnStore(self.root/'restore')
        target.replace_state(dict(version=2,profiles=[dict(id='general',type='direct')]),0)
        restore(target,catalog,self.root/'routes.json',doc,None)
        target=HvpnStore(target.directory)
        self.assertEqual(len(target.library),1)
        binding=target.config('one','first')[1]
        self.assertNotEqual(sid,binding['sourceId'])
        self.assertFalse(binding['enabled'])
        self.assertEqual(binding['filters'],config['filters'])
        detached=package(self.s,catalog,dict(choice,configs=[],profiles=[]))
        entry=detached['library'][0]['configs'][0]
        self.assertNotIn('filters',entry)
        self.assertTrue(all(n['enabled'] and n['priority']==0 for n in entry['servers']))
        restore(target,catalog,self.root/'routes.json',detached,None)
        self.assertEqual(len(HvpnStore(target.directory).library),1)

    def test_wireguard_private_transfer(self):
        from source_library import create
        from transfer import package, restore
        def key():
            return base64.b64encode(os.urandom(32)).decode()
        raw=f'[Interface]\nAddress = 10.77.0.2/32\nDNS = 10.77.0.1\nPrivateKey = {key()}\nMTU = 1350\n[Peer]\nPublicKey = {key()}\nEndpoint = example.org:51820\nAllowedIPs = 192.168.1.0/24\nPresharedKey = {key()}\nPersistentKeepalive = 0'
        create(self.s,dict(configId='src-wg',name='Home',kind='wireguard',file=raw))
        state=self.s.public_state()
        state['profiles'].insert(0,dict(id='wg',type='wireguard',name='Home',customSourceId='src-wg'))
        self.commit(state)
        routes=dict(revision=0,profiles=[])
        choice=dict(revision=self.s.revision,libraryRevision=0,profiles=['wg'],
                    configs=[],archives=[],routes=[],geo=[],settings=False)
        doc=package(self.s,routes,choice)
        target=HvpnStore(self.root/'restore')
        target.replace_state(dict(version=2,profiles=[dict(id='general',type='direct')]),0)
        restore(target,routes,self.root/'routes.json',doc,None)
        target=HvpnStore(target.directory)
        item=target.library[target.profile('wg')['customSourceId']]
        self.assertTrue(item['peer']==self.s.library['src-wg']['peer'])
        self.assertEqual(item['peer']['keepalive'],0)
        self.assertFalse(item['peer']['psk'] in json.dumps(target.public_state()))

    def test_grouped_keys(self):
        from source_library import create
        before = self.s.revision
        keys = [self.lines[0], '', self.lines[1], self.lines[0].partition('#')[0] + '#Alias']
        payload = dict(configId='src-group', name='Group', kind='vless', key='\r\n'.join(keys))
        with self.assertRaisesRegex(HvpnError, 'строки 3'):
            create(self.s, dict(payload, key='\n'.join(keys[:2]+['bad'])))
        with self.assertRaises(HvpnError):
            create(self.s, dict(payload, key='\n'.join([keys[0]]*101)))
        self.assertEqual(self.s.revision, before)
        create(self.s, dict(payload, key=payload['key']+'\ninvalid', skipInvalid=True))
        self.s = HvpnStore(self.root)
        self.assertEqual(self.s.revision, before+1)
        group = self.s.library['src-group']
        self.assertEqual(group['kind'], 'static')
        self.assertEqual([s['name'] for s in group['config']['servers']], ['Russia', 'EU'])
        state = self.s.public_state()
        for p in state['profiles'][:2]:
            p['configs'] = [dict(id='link-'+p['id'], name='Group', sourceId='src-group')]
        self.commit(state)
        state = self.s.public_state()
        state['profiles'][0]['configs'][0]['servers'][0]['enabled'] = False
        self.commit(state)
        self.assertFalse(self.s.profile('one')['configs'][0]['servers'][0]['enabled'])
        self.assertTrue(self.s.profile('two')['configs'][0]['servers'][0]['enabled'])
        self.s.import_vless_batch('two',[dict(id='group2',name='Another',key='\n'.join(self.lines))], self.s.revision)
        self.s = HvpnStore(self.root)
        added = self.s.profile('two')['configs'][-1]
        self.assertEqual(added['kind'],'static')
        self.assertEqual(len(added['servers']),3)
        self.assertEqual(len(self.s.library[added['sourceId']]['config']['servers']),3)
        self.assertNotIn('group2',self.s.sources)

    def test_hysteria2_local_and_transfer(self):
        from source_library import create
        from transfer import package, restore
        user, password, mask = [uuid.uuid4().hex for _ in range(3)]
        link = f'hy2://{user}:{password}@test.invalid/?sni=test.invalid&obfs=salamander&obfs-password={mask}'
        other = f'hysteria2://{user}%3A{password}@example.org:8443#Other'
        keys = '\n'.join([link+'#First',other,link+'#Alias'])
        create(self.s, dict(configId='src-hy',kind='hysteria2',name='QUIC',key=keys))
        rows = self.s.library['src-hy']['config']['servers']
        self.assertEqual(len(rows),2)
        out = self.s.nodes[rows[0]['id']]['outbound']
        self.assertEqual(out['settings']['port'],443)
        self.assertTrue(out['streamSettings']['hysteriaSettings']['auth']==user+':'+password)
        self.assertTrue(out['streamSettings']['finalmask']['udp'][0]['settings']['password']==mask)
        self.assertEqual(len(parse_private_nodes(json.dumps(out).encode())),1)
        self.s.refresh('one','first',lambda _: base64.b64encode((link+'#'+mask+'\n'+self.lines[0]).encode()))
        self.assertTrue(any(s['type']=='Hysteria2' for s in self.s.profile('one')['configs'][0]['servers']))
        for secret in (user,password,mask):
            self.assertFalse(secret in json.dumps(self.s.public_state()))
        for suffix in ('&insecure=1','&sni=other','&pinSHA256=bad','&unknown=1'):
            with self.assertRaises(HvpnError):
                create(self.s,dict(configId='src-bad',kind='hysteria2',name='Bad',key=link+suffix))
        catalog=dict(revision=0,profiles=[])
        choice=dict(revision=self.s.revision,libraryRevision=0,profiles=[],configs=[],
                    archives=[],routes=[],geo=[],settings=False,sourceIds=['src-hy'])
        doc=package(self.s,catalog,choice)
        target=HvpnStore(self.root/'restore')
        target.replace_state(dict(version=2,profiles=[dict(id='general',type='direct')]),0)
        restore(target,catalog,self.root/'routes.json',doc,None)
        self.assertEqual(len(target.library),1)
        self.assertEqual(len(next(iter(target.library.values()))['config']['servers']),2)

    def test_invalid_source_leaves_catalog_unchanged(self):
        from source_library import create
        before=(self.root/'store.json').read_bytes()
        for fields in [dict(kind='vless',key='invalid'),dict(kind='wireguard',file='[Interface]'),
                       dict(kind='openvpn',files=[],consent=False),dict(kind='static',key='invalid'),
                       dict(kind='ssh',custom={}),dict(kind='unknown')]:
            with self.assertRaises(HvpnError):
                create(self.s, dict(configId='src-test', name='Name', **fields))
        self.assertTrue(before==(self.root/'store.json').read_bytes())

    def test_bind_filter_refresh(self):
        state=self.s.public_state()
        self.assertNotIn(self.url.split('/')[-1],json.dumps(state))
        one,two,_=state['profiles']
        ref=state['sourceLibrary'][0]['id']
        one['configs'][0]['filters']=[dict(field='x-durev-block',value='RUSSIAN',exclude=False)]
        one['configs'][0]['servers'][2].update(priority=19,enabled=False)
        two['configs']=[dict(id='second',sourceId=ref,name='Secondary',
                             filters=[dict(field='name',value='rUsSiA',exclude=True)])]
        self.commit(state)
        def eligible(pid):
            return [n['name'] for n in self.s.profile(pid)['configs'][0]['servers'] if n['enabled'] and not n['filtered']]
        self.assertEqual(eligible('one'),['Russia'])
        self.assertEqual(eligible('two'),['EU','Other'])
        self.assertEqual(len(self.s.library),1)
        self.assertEqual((self.root/'store.json').read_text().count(self.url),1)
        count=[]
        self.s.refresh('two','second',lambda url: count.append(url) or '\n'.join(self.lines[1:]).encode())
        self.assertEqual(len(count),1)
        self.s=HvpnStore(self.root)
        self.assertEqual(eligible('one'),[])
        self.assertEqual(eligible('two'),['EU','Other'])
        # Deleted subscription entries must not remain eligible via the archive.
        self.assertEqual(self.s.profile('two')['archive'], [])
        self.assertEqual(self.s.profile('one')['archive'], [])
        self.assertEqual(self.s.profile('one')['configs'][0]['servers'][1]['priority'],19)
        state=self.s.public_state()
        state['profiles'][0]['configs'][0]['filters']=[]
        self.commit(state)
        self.assertEqual(eligible('one'),['EU'])

    def test_delete_requires_exact_confirmed_bindings_and_purges_archive(self):
        state = self.s.public_state()
        sid = state['sourceLibrary'][0]['id']
        state['profiles'][1]['configs'] = [dict(id='second',sourceId=sid)]
        self.commit(state)
        state = self.s.public_state()
        for profile in state['profiles']:
            profile['configs'] = []
        state['libraryChange'] = dict(id=sid,remove=True,detach=['first'])
        with self.assertRaises(HvpnError):
            self.commit(state)
        self.assertIn(sid, self.s.library)
        state['libraryChange']['detach'].append('second')
        self.commit(state)
        self.assertNotIn(sid,self.s.library)
        self.assertFalse(self.s.sources)
        self.assertEqual(len(self.s.state['profiles']),3)
        for profile in self.s.state['profiles']:
            self.assertFalse(profile['configs'])
            self.assertFalse(profile['archive'])

    def test_remove_custom_source_requires_confirmation_and_preserves_profile(self):
        state = self.s.public_state()
        state['profiles'].insert(0,dict(id='home',name='LAN',type='bypass',
                                        routing=dict(proxy=['domain:lan.example.org'])))
        self.commit(state)
        state = self.s.public_state()
        profile = state['profiles'][0]
        sid = profile.pop('customSourceId')
        profile['type'] = 'subscription'
        state['libraryChange'] = dict(id=sid,remove=True)
        with self.assertRaises(HvpnError):
            self.commit(state)
        state['libraryChange']['empty'] = ['home']
        self.commit(state)
        self.assertNotIn(sid,self.s.library)
        self.assertEqual(self.s.profile('home')['routing']['proxy'], ['domain:lan.example.org'])

    def test_detach_rename_relink_and_delete(self):
        state=self.s.public_state()
        ref=state['sourceLibrary'][0]['id']
        state['libraryChange']=dict(id=ref,remove=True)
        with self.assertRaises(HvpnError):self.commit(state)
        state['libraryChange']=dict(id=ref,name='Saved')
        state['profiles'][0]['configs']=[]
        self.commit(state)
        state=self.s.public_state()
        self.assertEqual(state['sourceLibrary'][0]['name'],'Saved')
        self.assertEqual(state['sourceLibrary'][0]['users'],[])
        state['profiles'][1]['configs']=[dict(id='new',sourceId=ref)]
        self.commit(state)
        self.assertEqual(len(self.s.profile('two')['configs'][0]['servers']),3)
        self.assertTrue(self.s.sources['new']==self.url)
        state=self.s.public_state()
        state['profiles'][1]['configs']=[]
        self.commit(state)
        self.commit(dict(self.s.public_state(),libraryChange=dict(id=ref,remove=True)))
        self.assertFalse(self.s.library)

    def test_legacy_same_url_preserves_controls(self):
        path=self.root/'store.json'
        old=json.loads(path.read_text())
        old.pop('library')
        profiles=old['state']['profiles']
        config=profiles[0]['configs'][0]
        config.pop('sourceId')
        profiles[1]['configs']=[dict(config,id='other')]
        old['sources']['other']=self.url
        path.write_text(json.dumps(old))
        self.s=HvpnStore(self.root)
        self.assertEqual(self.s.public_state()['sourceLibrary'][0]['users'],['one','two'])
        self.assertEqual(len(self.s.library),1)
        self.assertEqual(next(iter(HvpnStore(self.root).library)),next(iter(self.s.library)))

    def test_wireguard_shared_identity_own_routing(self):
        state=self.s.public_state()
        state['profiles'].insert(0,dict(id='home',name='Home',type='wireguard',
            custom=dict(host='vpn.example.org',port=51820,key=base64.b64encode(os.urandom(32)).decode(),
                        ip='10.1.1.2',dns='10.1.1.1',all=True)))
        self.commit(state)
        state=self.s.public_state()
        ref=self.s.profile('home')['customSourceId']
        state['profiles'].insert(1,dict(id='work',name='Work',type='wireguard',customSourceId=ref))
        self.commit(state)
        self.assertTrue(self.s.customKeys['home']==self.s.customKeys['work'])
        self.assertFalse(self.s.profile('work')['custom']['all'])
        self.assertTrue(self.s.profile('home')['custom']['all'])
        self.assertNotIn(self.s.customKeys['home'],json.dumps(self.s.public_state()))
