"""Exercise packaged importer and preview bridge using an isolated HOME."""
import base64
import json
import os
import runpy
from unittest.mock import patch
from pathlib import Path
import subprocess
import tempfile
import unittest
import uuid
from urllib.parse import urlencode

root = Path(__file__).resolve().parents[2]
bridge = root / "dist/Hvpn.app/Contents/MacOS/hvpnctl"


class DesktopCatalog(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.old = self.home / ".hvpn"
        self.old.mkdir()
        self.local = self.home / ".hvpn-desktop"
        self.file = self.old / "store.json"
        self.file.write_text(json.dumps(dict(state=dict(version=2,profiles=[
            dict(id="work",type="openvpn",name="Рабочий",configs=[dict(id="cfg")]),
            dict(id="general",type="direct")]), revision=4, imports={}, nodes={}, sources={})))
        self.before = self.old.stat().st_mode, self.file.stat(), self.file.read_bytes()
        self.private = str(uuid.uuid4())

    def tearDown(self):
        mode, st, raw = self.before
        self.assertEqual(self.old.stat().st_mode, mode)
        self.assertEqual(self.file.stat().st_mtime_ns, st.st_mtime_ns)
        self.assertTrue(self.file.read_bytes() == raw)
        self.assertEqual(list(self.old.iterdir()), [self.file])

    def send(self, path, body=None, code=200):
        request = dict(Action="panel-preview",Path="/api/hvpn/"+path, Local=True)
        if body is not None:
            request["Body"] = body
        output = subprocess.run([bridge], input=json.dumps(request).encode(), cwd=self.home, timeout=20,
                                env={"HOME":str(self.home)}, stdout=subprocess.PIPE, check=True).stdout
        self.assertFalse(self.private.encode() in output or b"vless://" in output or b"contentBase64" in output)
        reply = json.loads(output)["Panel"]
        self.assertEqual(reply["status"],code,reply["data"].get("error",""))
        return reply["data"]

    def test_custom_profiles(self):
        state = self.send("state")["state"]
        state["profiles"][:0] = [
            dict(id="plain", name="Прямой", type="bypass", routing=dict(proxy=["host.example"])),
            dict(id="remote", name="Сервер", type="ssh", custom=dict(
                host="host.example", user="test", port=2222, key="SHA256:" + "A"*43)),
            dict(id="home", name="Дом", type="wireguard", custom=dict(
                host="router.example", port=51820, ip="10.77.0.2", dns="10.77.0.1",
                key=base64.b64encode(os.urandom(32)).decode()))]
        state=self.send("state",dict(state=state,revision=4))["state"]
        self.assertEqual([p["type"] for p in state["profiles"][:3]],["bypass","ssh","wireguard"])
        def seeds():
            return json.loads((self.local/"store.json").read_text())["customKeys"]
        original=seeds()
        self.assertEqual(set(original),{"home","remote"})
        self.assertTrue(all(k not in json.dumps(state) for k in original.values()))
        state["profiles"][1]["custom"]["port"]=0
        self.send("state",dict(state=state,revision=5),400)
        state["profiles"][1]["custom"]["port"]=22
        self.send("state",dict(state=state,revision=5))
        self.assertTrue(seeds()==original)
        del state["profiles"][1]
        self.send("state",dict(state=state,revision=6))
        self.assertEqual(set(seeds()),{"home"})

    def test_isolation(self):
        response = self.send("state")
        self.assertTrue(response["readiness"]["local"])
        self.assertEqual(response["revision"], 4)
        self.send("action",dict(action="connect",profileId="work"),400)
        self.send("restart",dict(confirm=True),400)
        self.assertFalse(self.local.exists())
        state=response["state"]
        state["profiles"][0]["autoConnect"]=True
        state["settings"]["probeConcurrency"]=16
        state["settings"]["disableIPCheck"]=True
        updated=self.send("state",dict(state=state,revision=4))
        self.assertEqual(updated["revision"],5)
        self.assertTrue(self.send("state")["state"]["settings"]["disableIPCheck"])
        self.send("state",dict(state=state,revision=4),409)
        self.assertTrue(self.send("state")["state"]["profiles"][0]["autoConnect"])
        self.assertEqual((self.local/"store.json").stat().st_mode&0o777,0o600)
        self.assertEqual(self.local.stat().st_mode&0o777,0o700)

    def test_linked_routing(self):
        state=self.send("state")["state"]
        work, general=state["profiles"]
        state["geoCatalog"]=[dict(id="local",kind="geoip",code="ru",name="Local")]
        for p in state["profiles"]:
            p.update(routingProfileId="route-shared",
                     customRouting=dict(proxy=["custom.invalid"],block=["saved.invalid"]),
                     routing=dict(proxy=["shared.invalid"],ignore=["10.0.0.0/8"],
                                  block=["ads.invalid"],geo=dict(block=["local"])))
        self.send("state",dict(state=state, revision=4))
        data=self.send("state")
        work,general=data["state"]["profiles"]
        self.assertEqual(work["routingProfileId"],"route-shared")
        self.assertEqual(work["routing"]["proxy"],["shared.invalid"])
        self.assertEqual(general["routing"]["proxy"],[])
        self.assertEqual(general["routing"]["geo"]["block"],["local"])
        self.assertEqual(general["customRouting"]["block"],["saved.invalid"])
        archive=bridge.parents[1] / "Resources/management.pyz"
        with patch.dict(os.environ, HOME=str(self.home)):
            module=runpy.run_path(str(archive))["validate_state"].__globals__
        module["merge_work_rules"](work,dict(route_cidrs=["192.0.2.0/24"]))
        self.assertEqual(work["routing"]["proxy"],["shared.invalid"])
        self.assertEqual(work["customRouting"]["proxy"],["custom.invalid","192.0.2.0/24"])
        work["routingProfileId"]=["route-one","route-two"]
        self.send("state",dict(state=data["state"],revision=data["revision"]),400)
        work["routingProfileId"]=""
        work["routing"]=work.pop("customRouting")
        self.send("state",dict(state=data["state"],revision=data["revision"]))
        work,general=self.send("state")["state"]["profiles"]
        self.assertNotIn("routingProfileId",work)
        self.assertEqual(work["routing"]["proxy"],["custom.invalid","192.0.2.0/24"])
        self.assertEqual(general["routingProfileId"],"route-shared")

    def test_network_conditions(self):
        data = self.send("state")
        rule = "away|192.168.10.1|192.168.10.0/24|" + "a" * 64
        def save(data, status=200):
            return self.send("state", dict(state=data["state"], revision=data["revision"]), status)
        data["state"]["profiles"][0]["networkRule"] = rule
        data = save(data)
        n, = data["state"]["knownNetworks"]
        self.assertEqual(n["certificate"], "a" * 64)
        self.assertEqual(data["state"]["profiles"][0]["networkFilters"], [dict(n, exclude=True)])
        del data["state"]["profiles"][0]["networkFilters"]
        data = save(data)
        self.assertTrue(data["state"]["profiles"][0]["networkFilters"][0]["exclude"])
        more = dict(name="Офис", ssid="Guest", mac="02:12:34:56:78:90")
        data["state"]["profiles"][0]["networkFilters"].append(more)
        data = save(data)
        self.assertIn(more, data["state"]["knownNetworks"])
        data["state"]["profiles"][0]["networkFilters"] = []
        data = save(data)
        self.assertFalse(data["state"]["profiles"][0].get("networkFilters"))
        self.assertEqual(len(data["state"]["knownNetworks"]), 2)
        for bad in [dict(name="Empty"), dict(more, mac="invalid"), dict(n, subnet="")]:
            data["state"]["knownNetworks"] = [bad]
            save(data, 400)
        data["state"]["knownNetworks"] = []
        self.assertEqual(save(data)["state"]["knownNetworks"], [])

    def test_profile_icons(self):
        def save(data):
            return self.send("state", dict(state=data["state"], revision=data["revision"]))

        data = self.send("state")
        work, general = data["state"]["profiles"]
        self.assertEqual((work["icon"], general["icon"]), ("", ""))
        work["icon"], general["icon"] = "home", "leaf"
        data = save(data)
        work, general = data["state"]["profiles"]
        # A client predating this field may send unrelated changes.
        del work["icon"], general["icon"]
        work["name"] = "Office"
        save(data)
        data = self.send("state")
        work, general = data["state"]["profiles"]
        self.assertEqual((work["name"], work["icon"], general["icon"]), ("Office", "home", "leaf"))
        work["icon"], general["icon"] = "", "unrecognized"
        data = save(data)
        self.assertEqual([p["icon"] for p in data["state"]["profiles"]], ["", ""])
        data["state"]["profiles"][0]["icon"] = ["home"]
        self.assertEqual(save(data)["state"]["profiles"][0]["icon"], "")

    def test_vless(self):
        def row(i):
            return dict(id="node"+str(i), name="Test "+str(i), tier="primary",
                        key="vless://"+self.private+"@server.invalid:443?security=tls&type=ws&path=/"+str(i)+"#Test")
        request=dict(profileId="personal",createProfileName="Личный",configs=[row(1),row(2)],revision=4)
        self.send("vless/batch",{**request,"configs":[row(1),{}]},400)
        self.assertEqual(self.send("state")["revision"],4)
        state=self.send("vless/batch",request)["state"]
        self.assertEqual(len(state["profiles"][1]["configs"]),2)
        profile = self.send("state")["state"]["profiles"][1]
        self.assertTrue(all(c["sourceConfigured"] and len(c["servers"])==1 for c in profile["configs"]))

    def test_library_bridge(self):
        def row(i,tag):
            return dict(id='cid'+str(i),name='Fixture '+str(i),
                        key='vless://'+self.private+'@server.invalid:443?security=tls&type=ws&path=/'+str(i)+'&x-durev-block='+tag+'#Test')
        made=self.send("vless/batch",dict(profileId='a',createProfileName='First',revision=4,
                                         configs=[row(1,'russian'),row(2,'torrent')]))
        state=made['state']
        self.assertEqual(len(state['sourceLibrary']),2)
        configs=[dict(id='second'+str(i),sourceId=c['sourceId'],name=c['name'],
                      filters=[dict(field='x-durev-block',value='russian',exclude=False)])
                 for i,c in enumerate(state['profiles'][1]['configs'])]
        state['profiles'].insert(2,dict(id='b',type='subscription',name='Second',configs=configs))
        self.send("state",dict(state=state,revision=made['revision']))
        state=self.send("state")['state']
        result=state['profiles'][2]['configs']
        self.assertEqual([x['servers'][0]['filtered'] for x in result],[False,True])
        self.assertEqual([x['servers'][0]['filtered'] for x in state['profiles'][1]['configs']],[False,False])
        self.assertEqual(state['sourceLibrary'][0]['users'],['a','b'])
        self.assertTrue(all(c['sourceConfigured'] for c in result))

    def test_json_and_unsupported_parameters(self):
        archive=bridge.parents[1] / "Resources/management.pyz"
        with patch.dict(os.environ, HOME=str(self.home)):
            parse=runpy.run_path(str(archive))["parse_private_nodes"]
        entry=dict(protocol="vless",settings=dict(vnext=[
            dict(address="example.invalid",port=443,users=[dict(id=self.private)])]))
        def parse_one(item):
            return next(iter(parse(json.dumps(dict(outbounds=[item])).encode()).values()))
        self.assertTrue(parse_one(entry).get("outbound"))
        self.assertEqual(parse_one(dict(entry, sendThrough="lo0"))["unsupported_reason"],"external_dependency")
        uri="vless://"+self.private+"@server.invalid:443?type=quic&x-durev-fixed=1&security=tls"
        node=next(iter(parse(uri.encode()).values()))
        self.assertEqual(node["parameter_values"],{"type":"quic","x-durev-fixed":"1"})

    def test_reality_transports(self):
        archive = bridge.parents[1] / "Resources/management.pyz"
        with patch.dict(os.environ, HOME=str(self.home)):
            parse = runpy.run_path(str(archive))["parse_private_nodes"]
        def node(transport, **fields):
            params = dict(type=transport, security="reality", fp="chrome", sni="test.invalid",
                          pbk=base64.urlsafe_b64encode(os.urandom(32)).decode().rstrip("="), **fields)
            uri = "vless://" + self.private + "@server.invalid:443?" + urlencode(params) + "#" + transport + "+reality"
            return next(iter(parse(uri.encode()).values()))

        grpc = node("grpc", serviceName="", mode="gun", authority="authority.invalid")
        self.assertEqual(grpc["name"], "grpc+reality")
        self.assertEqual(grpc["outbound"]["streamSettings"]["grpcSettings"],
                         {"authority":"authority.invalid", "multiMode":False})
        multi = node("grpc", mode="multi", serviceName="sample/v1")
        self.assertEqual(multi["outbound"]["streamSettings"]["grpcSettings"],
                         {"multiMode":True, "serviceName":"sample/v1"})
        self.assertFalse(node("grpc")["outbound"]["streamSettings"]["grpcSettings"]["multiMode"])
        for invalid in (dict(mode="unsupported"), dict(authority="host\ninvalid"), dict(serviceName="bad\x00")):
            self.assertTrue(node("grpc", **invalid)["unsupported"])

        xmux = dict(maxConcurrency="12-24", maxConnections=0, cMaxReuseTimes=0,
                    hKeepAlivePeriod=0, hMaxRequestTimes="600-900", hMaxReusableSecs="1800-3000")
        extra = dict(xmux=xmux, xPaddingBytes="100-1000", scMaxEachPostBytes=1000000,
                     scMinPostsIntervalMs=30, scMaxBufferedPosts=10, scMaxConcurrentPosts=10,
                     scStreamUpServerSecs="20-80", noGRPCHeader=False, noSSEHeader=False)
        xhttp = node("xhttp", mode="auto", host="host.invalid", path="/example", extra=json.dumps(extra))
        self.assertTrue(xhttp["xhttp_legacy_option"])
        self.assertEqual(xhttp["outbound"]["streamSettings"]["xhttpSettings"],
                         dict(host="host.invalid", path="/example", mode="auto", extra=extra))
        for bad in (dict(maxConnections=2), dict(maxConcurrency="7-2"), dict(maxConnections=True),
                    dict(hMaxRequestTimes=2**31), dict(hKeepAlivePeriod="1-2"), dict(other=1)):
            rejected = node("xhttp", extra=json.dumps(dict(extra, xmux=dict(xmux, **bad))))
            self.assertEqual(rejected["unsupported_parameters"], ["extra"])
        for malformed in ('{"xmux":null}', '{"xmux":{"maxConnections":0,"maxConnections":1}}',
                          '{"downloadSettings":{}}', '{"xmux":{"maxConcurrency":{}}}'):
            self.assertTrue(node("xhttp", extra=malformed)["unsupported"])

        for n in (grpc, multi, xhttp):
            self.assertEqual(n["outbound"]["streamSettings"]["security"], "reality")
            config = json.dumps({"outbounds":[n["outbound"]]}).encode()
            result = subprocess.run([root/"build/engines/xray", "run", "-test", "-config", "stdin:"],
                                    input=config, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
            self.assertEqual(result.returncode, 0)

    def test_refresh(self):
        # No DNS, sockets, real engines or HTTP. Only the parser, merging,
        # geodata rotation and catalogue transactions run here.
        archive=bridge.parents[1] / "Resources/management.pyz"
        with patch.dict(os.environ, HOME=str(self.home)):
            adapter=runpy.run_path(str(archive))
        run=adapter["run"]
        profiles=self.send("state")["state"]["profiles"]
        profiles.insert(1,dict(id="personal",type="subscription",name="Demo",configs=[dict(id="sub",name="Test",kind="url")]))
        run(dict(op="state",data=dict(revision=4,state=dict(version=2,profiles=profiles))))
        ref=dict(profileId="personal",configId="sub")
        run(dict(op="source",data={**ref,"url":"https://test.invalid/"+self.private}))
        def fake(url):
            return ("vless://"+self.private+"@server.invalid:443?security=tls&type=ws&path=/one#Fixture").encode()
        with patch.dict(run.__globals__,fetch_subscription_bytes=fake):
            result=run(dict(op="refresh",data=ref))
            self.assertEqual(result["result"]["serverCount"],1)
        with patch.dict(run.__globals__,fetch_subscription_bytes=lambda _:b"invalid"):
            with self.assertRaises(ValueError):
                run(dict(op="refresh",data=ref))
        self.assertEqual(self.send("state")["revision"],result["revision"])
        updater=adapter["GeoDataUpdater"]
        geo=updater(archive.parent,self.local/"geodata",downloader=lambda url:b"fake",validator=lambda *args:None)
        self.assertEqual(geo.refresh([])["changedCount"],2)
        restored=run(dict(op="read"))["geo"]
        self.assertEqual(restored["intervalHours"],24)
        self.assertGreater(restored["nextCheckAt"],restored["checkedAt"])
        def fail(*args):
            raise ValueError()
        geo.validator=fail
        geo.downloader=lambda _:b"broken"
        with self.assertRaises(ValueError):
            geo.refresh([])
        self.assertEqual(run(dict(op="read"))["geo"]["version"],restored["version"])

    def test_provider_labels_for_display_only(self):
        archive=bridge.parents[1] / "Resources/management.pyz"
        with patch.dict(os.environ, HOME=str(self.home)):
            support=runpy.run_path(str(archive))["parse_private_nodes"].__globals__["node_support"]
        for name, labels in {
                "x-durev-block":"autoloca bridge regular russian torrent warp whitelist",
                "x-durev-type":"common BRIDGE LUXHOST WARP_COMMON UFO MOBILE_BS YCDN_COMMON"}.items():
            for value in labels.split():
                result=support({"compatibility_parameters":{name:value}})
                self.assertEqual(result["parameterValues"],{name:value})
                self.assertIn(name,result["ignoredParameters"])
            for value in [self.private, "WARP_COMMON.extra", "opaquevalue", "https://example.invalid"]:
                self.assertIsNone(support({"compatibility_parameters":{name:value}})["parameterValues"][name])

    def test_numeric_provider_priority_is_not_a_credential(self):
        def row(index,query,display):
            return dict(id="cfg"+str(index), name="Fixture", tier="primary",
                        key="vless://"+self.private+"@server.invalid:443?security=tls&type=ws&path=/fixture"+
                            str(index)+"&"+query+"#"+display)
        name="Auto 2 🇪🇺 → [🚀 Оптимальная]"
        configs=[row(1,"x-durev-prio=2&x-durev-block=0&x-durev-fixed=true&concurrency=8",name),
                 row(2,"x-durev-prio=opaquevalue","Auto opaquevalue"),
                 row(3,"x-durev-prio=3&host=3","Auto 3"),
                 row(4,"x-durev-prio=2","Auto "+self.private),
                 row(5,"concurrency=4&x-durev-block=regular&x-durev-type=common","Auto 4"),
                 row(6,"concurrency=8&host=8","Auto 8")]
        req=dict(profileId="personal",createProfileName="Личный",configs=configs,revision=4)
        state=self.send("vless/batch",req)["state"]
        rows=[c["servers"][0] for c in state["profiles"][1]["configs"]]
        self.assertEqual(rows[0]["name"], name)
        self.assertEqual(rows[0]["priority"], 0)
        self.assertEqual(rows[0]["parameterValues"], {"x-durev-prio":"2", "x-durev-block":"0", "x-durev-fixed":"true", "concurrency":"8"})
        self.assertIsNone(rows[1]["parameterValues"]["x-durev-prio"])
        self.assertNotIn("opaquevalue", json.dumps(rows))
        self.assertTrue(all("tier" not in c for c in state["profiles"][1]["configs"]))
        self.assertEqual(rows[4]["name"],"Auto 4")
        self.assertEqual(rows[4]["parameterValues"],{"concurrency":"4","x-durev-block":"regular","x-durev-type":"common"})
        self.assertTrue(all("<redacted>" in rows[i]["name"] for i in (1,2,3,5)))

    def test_add_library_without_profile(self):
        key="vless://"+self.private+"@test.invalid:443?security=tls&type=tcp#Local"
        data=dict(configId="src-new",name="Local",kind="vless",key=key)
        self.send("create-source",dict(data,key="invalid"),400)
        reply=self.send("create-source",data)
        view=reply["state"]
        self.assertEqual(len(view["profiles"]),2)
        item=next(s for s in view["sourceLibrary"] if s["id"]=="src-new")
        self.assertEqual(item["users"],[])
        self.assertEqual(item["count"],1)
        self.send("create-source",dict(data,configId="src-duplicate"),400)
        view["profiles"].insert(0,dict(id="new",type="subscription",name="Linked",
            configs=[dict(id="attached",sourceId=item["id"],name="Local")]))
        result=self.send("state",dict(state=view,revision=reply["revision"]))
        self.assertEqual(result["state"]["profiles"][0]["configs"][0]["kind"],"vless")

    def test_import(self):
        raw=b"client\ndev tun\nremote test.invalid 443\nauth-user-pass\nroute 192.0.2.0 255.255.255.0\n"
        def bundle(name):
            return dict(profileId="work",configId="cfg",files=[dict(name=name,contentBase64=base64.b64encode(raw).decode())],consent=True)
        self.send("import",bundle("../test.ovpn"),400)
        self.send("import",bundle("test.ovpn"))
        p=self.send("state")["state"]["profiles"][0]
        self.assertTrue(p["configs"][0]["imported"])
        self.assertIn("192.0.2.0/24",p["routing"]["proxy"])

if __name__ == "__main__":
    unittest.main()
