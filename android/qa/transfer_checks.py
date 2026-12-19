"""macOS only. Uses the packaged desktop importer and disposable test catalogs."""
from pathlib import Path
import base64
import json
import secrets
import subprocess
import sys
import tempfile
import uuid

android = Path(__file__).resolve().parents[1]
mac = android.parent / "macos"
sys.path.insert(0, str(mac / "Tests"))
from transfer_test import TransferTest, parse_private_nodes


def compile_tools(tmp):
    # Compile the same CryptoKit code used by the app. No duplicate cipher in the test.
    code = (mac / "App/Transfer.swift").read_text().split("// Serialize with edits")[0]
    swift = tmp / "codec.swift"
    swift.write_text(code + """
let input = FileHandle.standardInput.readDataToEndOfFile()
let i = input.firstIndex(of: 10)!
let password = String(decoding: input.prefix(i), as: UTF8.self).precomposedStringWithCanonicalMapping
let bytes = Data(input.dropFirst(i+1))
let output: Data
switch CommandLine.arguments[1] {
case "seal": output = try TransferCipher.encrypt(bytes, password: password)
case "pack": output = try TransferCipher.packPlain(bytes)
case "open":
    if try TransferCipher.needsPassword(bytes) {
        output = try TransferCipher.decrypt(bytes, password: password)
    } else {
        precondition(password.isEmpty)
        output = try TransferCipher.unpackPlain(bytes)
    }
default: exit(1)
}
FileHandle.standardOutput.write(output)
""")
    subprocess.run(["swiftc", str(swift), "-o", str(tmp / "codec")], check=True)
    subprocess.run(["go", "build", "-o", str(tmp / "engine"), "."], cwd=android / "engine", check=True)


def fixture(test):
    uri = "vless://" + str(uuid.uuid4()) + "@example.org:443?security=tls&type=tcp&x-durev-block=russian"
    nodes = parse_private_nodes(uri.encode())
    state = json.loads(test.path.read_bytes())
    config = state["state"]["profiles"][2]["configs"][0]
    config.update(kind="vless", name="Lab", servers=[dict(id=next(iter(nodes)), priority=7)],
                  filters=[dict(field="x-durev-block",value="russian",exclude=False)])
    state.update(nodes=nodes)
    state["sources"]["link"] = uri
    test.path.write_text(json.dumps(state))
    from h_vpn_store import HvpnStore
    test.config["sourceIds"] = [HvpnStore(test.directory).config("work", "work0")[1]["sourceId"]]
    test.config["profiles"].append("general")
    return test.transfer("export", choice=test.config)


def swift(tmp, op, password, data):
    result = subprocess.run([tmp / "codec", op], input=password+b"\n"+data, capture_output=True)
    assert result.returncode == 0
    return result.stdout


def mobile(tmp, op, password, data, stage=None):
    header = json.dumps(dict(op=op, password=password.decode(), stageDatabases=op in ('open','unpack'))).encode()
    result = subprocess.run([tmp / "engine", "transfer"], cwd=stage or tmp, input=header+b"\n"+data, capture_output=True)
    assert not result.stderr and result.returncode == 0, (op, result.returncode)
    return result.stdout


def standalone(tmp, test):
    tmp = tmp.resolve()
    from source_library_test import SourceLibraryTest, HvpnStore
    import os
    source = SourceLibraryTest()
    source.setUp()
    try:
        private, psk, _ = source.standalone_sources()
        # Run the actual desktop export over private pipes, with no profiles.
        home = tmp / 'source-home'
        home.mkdir()
        os.rename(source.root, home / '.hvpn-desktop')
        test.env.update(HOME=str(home), HVPN_ROUTING_FILE=str(home/'routes.json'))
        choice = dict(revision=source.s.revision,libraryRevision=0,profiles=[],configs=[],archives=[],
                      geo=[],routes=[],settings=False,sourceIds=list(source.s.library))
        payload = test.transfer("export",choice=choice)
        assert not payload["profiles"] and len(payload["library"]) == 7
        password = secrets.token_hex(18).encode()
        encrypted = swift(tmp,"seal",password,json.dumps(payload).encode())
        assert all(value.encode() not in encrypted for value in (private,psk,source.url))
        doc = json.loads(mobile(tmp,"open",password,encrypted))
        assert not doc["profiles"] and not doc["sets"] and not doc["stored"]
        assert len(doc["library"]) == 7 and len({s["id"] for s in doc["library"]}) == 7
        by_name = {s["name"]:s for s in doc["library"]}
        assert by_name["Primary"]["subscription"] == source.url
        assert by_name["vless"]["originalVless"] == source.lines[0]
        assert len(by_name["static"]["servers"]) == 2
        assert "ip_cidr:192.0.2.0/24" in by_name["openvpn"]["fileRoutes"]
        assert psk in by_name["wireguard"]["raw"]
        encrypted = mobile(tmp,"seal",password,json.dumps(doc).encode())
        back = json.loads(swift(tmp,"open",password,encrypted))
        dest = tmp/'source-restore'
        dest.mkdir()
        test.env.update(HOME=str(dest), HVPN_ROUTING_FILE=str(dest/'routes.json'))
        options = test.transfer("options", back)
        rows = options.pop("rows")
        assert len(rows) == 7 and all('match' not in row for row in rows)
        options['choice'] = dict(ids=[r['id'] for r in rows], actions={})
        preview = test.transfer("inspect",back,**options)
        assert preview["profiles"] == 0 and preview["newSources"] == 7
        test.transfer("commit",back,**options)
        store = HvpnStore(dest/'.hvpn-desktop')
        restored = {s["name"]:s for s in store.library.values()}
        assert len(store.state["profiles"]) == 1 and len(restored) == 7
        assert restored["ssh"]["key"] == source.s.library["src-ssh"]["key"]
        assert restored["wireguard"]["key"] == private and restored["wireguard"]["peer"]["psk"] == psk
        assert restored["vless"]["url"] == source.lines[0]
        assert restored["Primary"]["url"] == source.url
        assert restored["openvpn"]["bundle"]["route_metadata"]["route_cidrs"] == ["192.0.2.0/24"]
        print("7 standalone sources macOS → Android → macOS OK. No VPN profiles added.")
    finally:
        source.doCleanups()


def main(tmp):
    test = TransferTest()
    test.setUp()
    try:
        archive = fixture(test)
        # Tiny GeoIP/GeoSite protobufs, including the two built-in groups.
        def field(n, data):
            return bytes([n*8+2, len(data)]) + data
        files = {
            "geoip.dat": field(1, field(1,b"RU")+field(2, field(1, bytes([192,0,2,0]))+bytes([16,24]))),
            "geosite.dat": field(1, field(1,b"CATEGORY-RU")+field(2,bytes([8,2])+field(2,b"example.org")))
        }
        archive["databases"] = {k:base64.b64encode(v).decode() for k,v in files.items()}
        archive["geo"].append(dict(id="geo-spare", name="Сайты",kind="geosite",code="category-ru",sourceUrl=""))
        raw = json.dumps(archive).encode()
        # Exercise both codecs and the real mobile catalog converter. The long
        # input also checks that the private pipe is not limited to 32 KiB.
        for pw in (b"", secrets.token_hex(1)[:1].encode(), b" ", secrets.token_hex(18000).encode()):
            seal, read = ("seal", "open") if pw else ("pack", "unpack")
            file = swift(tmp, seal, pw, raw)
            assert file.startswith(b"HVPN\x01" if pw else b"HVPN\x02")
            with tempfile.TemporaryDirectory(dir=tmp) as stage:
                payload = mobile(tmp, read, pw, file, stage)
                result = json.loads(swift(tmp, "open", pw, mobile(tmp, seal, pw, payload, stage)))
            assert result["databases"] == archive["databases"]
            assert next(iter(result["keys"].values())) == test.key
            assert len(result["profiles"]) == len(archive["profiles"])
        print("Plain, single-character, space and long password transfers OK.")
        password = ("и\u0306"+secrets.token_hex(24)).encode()
        encrypted = swift(tmp, "seal", password, json.dumps(archive).encode())
        payload = mobile(tmp, "open", password, encrypted)
        data = json.loads(payload)
        assert len(data["profiles"]) == 3 and not data["stored"]
        work = data["profiles"][0]
        assert work["type"] == "OpenVPN" and work["sources"][0]["servers"][0]["needsAuth"]
        assert len(data["library"]) == 1
        assert work["sources"][0]["libraryId"] == data["library"][0]["id"]
        assert "raw" not in work["sources"][0] and data["library"][0]["raw"]
        assert payload.count(base64.b64encode(test.credential)) == 1
        assert data["generalRoute"]
        assert data["geoNames"]["geosite:category-ru"] == "Сайты"
        assert data["databases"] is True
        assert all((tmp/k).read_bytes()==v for k,v in files.items())
        personal = data["profiles"][2]
        binding = personal["sources"][0]
        assert binding["servers"][0]["priority"] == 7
        assert binding["servers"][0]["parameters"]["x-durev-block"] == "russian"
        assert binding["filters"] == [dict(field="x-durev-block",value="russian",exclude=False)]
        rules = next(r for r in data["sets"] if r["id"] == personal["route"])
        assert "geoip:ru" in rules["via"]
        encrypted = mobile(tmp, "seal", password, payload)
        result = json.loads(swift(tmp, "open", password, encrypted))
        assert result["databases"]==archive["databases"]
        assert any(g["name"]=="Сайты" for g in result["geo"])
        assert next(iter(result["keys"].values())) == test.key
        assert len(result["bundles"]) == len(archive["bundles"]) == 1
        assert list(result["bundles"].values()) == list(archive["bundles"].values())
        profile = next(p for p in result["profiles"] if p["type"]=="subscription")
        assert profile["configs"][0]["filters"] == binding["filters"]
        profile["configs"][0]["servers"][0]["enabled"] = False
        options = test.transfer("options", result)
        rows = options.pop("rows")
        profiles = [r for r in rows if r['id'].startswith('p:') and r.get('match')]
        assert len(profiles) == 3
        options['choice'] = dict(ids=[r['id'] for r in rows], actions={r['id']:'replace' for r in profiles})
        preview = test.transfer("inspect", result, **options)
        assert preview['replaced'] == 3 and not preview['copies']
        test.transfer("commit", result, **options)
        from h_vpn_store import HvpnStore
        restored = HvpnStore(test.directory)
        selected = restored.profile('personal')['configs'][0]
        assert selected['filters'] == binding['filters']
        assert selected['servers'][0]['priority'] == 7 and not selected['servers'][0]['enabled']
        print("macOS → Android → macOS OK. Desktop commit in isolated HOME OK.")
        standalone(tmp, test)
    finally:
        test.doCleanups()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as d:
        compile_tools(Path(d))
        main(Path(d))
