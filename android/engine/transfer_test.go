package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"hvpn/core"
	"strings"
	"testing"
)

func TestTransferCipher(t *testing.T) {
	secret := rand.Text()
	password := rand.Text()
	first, err := encrypt([]byte(secret), password+"е\u0308")
	second, err2 := encrypt([]byte(secret), password+"ё")
	if err != nil || err2 != nil || bytes.Equal(first, second) || bytes.Contains(first, []byte(secret)) || !bytes.HasPrefix(first, []byte(magic)) {
		t.Fatal("envelope")
	}
	raw, err := decrypt(first, password+"ё")
	if err != nil || string(raw) != secret {
		t.Fatal("NFC roundtrip")
	}
	for _, pos := range []int{0, headerSize - 1, headerSize, headerSize + 12, len(second) - 1} {
		modified := bytes.Clone(second)
		modified[pos] ^= 1
		if raw, err = decrypt(modified, password+"ё"); err == nil || len(raw) != 0 {
			t.Fatal("accepted altered envelope")
		}
	}
	if raw, err = decrypt(second, rand.Text()); err == nil || len(raw) != 0 {
		t.Fatal("wrong password")
	}
	if _, err = encrypt([]byte(secret), ""); err == nil {
		t.Fatal("empty password must not implicitly disable encryption")
	}
	for _, pass := range []string{password[:1], " ", " " + password + " ", strings.Repeat(password, 1400)} {
		file, e := encrypt([]byte(secret), pass)
		if e != nil {
			t.Fatal("valid password rejected")
		}
		raw, e = decrypt(file, pass)
		if e != nil || string(raw) != secret {
			t.Fatal("password round trip")
		}
	}
}

func TestPlainArchive(t *testing.T) {
	payload := []byte(rand.Text())
	file, err := packPlain(payload)
	if err != nil || !bytes.HasPrefix(file, []byte(plainMagic)) || !bytes.HasSuffix(file, payload) {
		t.Fatal("plain envelope")
	}
	raw, err := unpackPlain(file)
	if err != nil || !bytes.Equal(raw, payload) {
		t.Fatal("plain round trip")
	}
	if _, err = decrypt(file, rand.Text()); err == nil {
		t.Fatal("plain file accepted as encrypted")
	}
	protected, err := encrypt(payload, rand.Text())
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{nil, file[:4], file[:len(file)-1], protected} {
		if _, err = unpackPlain(invalid); err == nil {
			t.Fatal("invalid plain file accepted")
		}
	}
	for _, pos := range []int{0, len(plainMagic), len(file) - 1} {
		altered := bytes.Clone(file)
		altered[pos] ^= 1
		if _, err = unpackPlain(altered); err == nil {
			t.Fatal("damaged file accepted")
		}
	}
}

func TestImportedCatalogApplies(t *testing.T) {
	a := emptyArchive()
	key := func() string { return base64.StdEncoding.EncodeToString(random(32)) }
	a.Keys["home"] = key()
	nodes, err := parse("vless://" + rand.Text() + "@example.org:443?security=tls")
	if err != nil {
		t.Fatal("fixture")
	}
	a.Nodes["node"] = object{"id": "node", "outbound": nodes[0].outbound}
	a.Sources["one"] = "https://example.org/" + rand.Text()
	a.Sources["unselected"] = "https://example.org/" + rand.Text()
	a.Profiles = []object{
		{"id": "home", "type": "wireguard", "custom": object{"ip": "10.8.0.2", "dns": "10.8.0.1", "host": "vpn.example.org", "port": 51820, "key": key(), "all": true}},
		{"id": "personal", "type": "subscription", "routingProfileId": "route-lab", "configs": []object{
			{"id": "one", "enabled": false, "servers": []object{{"id": "node", "priority": 31}}},
			{"id": "two", "servers": []object{{"id": "node", "priority": 9}}},
		}},
		{"id": "general", "type": "direct", "routing": object{"block": []string{"blocked.example.org"}}},
	}
	a.Routes = []object{{"id": "route-lab", "routing": object{"proxy": []string{"domain_suffix:example.org"}, "ignore": []string{"domain:ignore.example.org"}}}}
	data, err := fromArchive([]byte(compact(a)))
	if err != nil {
		t.Fatal("import")
	}
	payload := []byte(compact(data))
	if bytes.Contains(payload, []byte(a.Sources["unselected"])) {
		t.Fatal("unselected material")
	}
	var cfg config
	if json.Unmarshal(payload, &cfg) != nil || len(cfg.Profiles) != 2 || len(cfg.Profiles[1].Sources) != 2 {
		t.Fatal("mobile projection")
	}
	c, err := core.New(core.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e := engine{core: c, up: &uplink{}}
	if e.apply(cfg) != nil {
		t.Fatal("catalog rejected by live engine")
	}
	got := e.config.Profiles[1].Nodes
	if len(got) != 1 || got[0].Disabled || got[0].Priority != 9 {
		t.Fatal("duplicate node priority")
	}
	if route, err := c.Route("blocked.example.org"); err != nil || route.Action != core.Block {
		t.Fatal("general block")
	}
	back, err := toArchive(payload)
	if err != nil || !bytes.Contains(back, []byte(a.Sources["one"])) {
		t.Fatal("lost subscription")
	}
	again, err := fromArchive(back)
	if err != nil || json.Unmarshal([]byte(compact(again)), &cfg) != nil || e.apply(cfg) != nil {
		t.Fatal("reimport")
	}
}

func TestUnsupportedProfileRemainsIsolated(t *testing.T) {
	a := emptyArchive()
	a.Profiles = []object{{"id": "work", "type": "openvpn", "configs": []object{{"id": "work0"}}}}
	a.Bundles["work0"] = object{"files": object{"profile.ovpn": rand.Text()}}
	a.Bundles["other"] = object{"files": object{"other.ovpn": rand.Text()}}
	data, err := fromArchive([]byte(compact(a)))
	if err != nil || len(data["profiles"].([]object)) != 0 || len(data["stored"].([]object)) != 1 {
		t.Fatal("opaque import")
	}
	out, err := toArchive([]byte(compact(data)))
	if err != nil || !bytes.Contains(out, []byte("profile.ovpn")) || bytes.Contains(out, []byte("other.ovpn")) {
		t.Fatal("wrong bundle material")
	}
}

func TestMixedSourceAndIncompleteRoutes(t *testing.T) {
	a := emptyArchive()
	nodes, err := parse("vless://" + rand.Text() + "@example.org:443?security=tls")
	if err != nil {
		t.Fatal("fixture")
	}
	a.Nodes["ok"] = object{"id": "ok", "outbound": nodes[0].outbound}
	a.Nodes["legacy"] = object{"id": "legacy", "unsupported": true}
	a.Profiles = []object{{"id": "vpn", "type": "subscription", "configs": []object{
		{"id": "mixed", "servers": []object{{"id": "ok"}, {"id": "legacy"}}},
	}}}
	data, err := fromArchive([]byte(compact(a)))
	if err != nil || len(data["profiles"].([]object)) != 1 || len(data["stored"].([]object)) != 1 {
		t.Fatal("missing fallback copy")
	}
	var cfg config
	if json.Unmarshal([]byte(compact(data)), &cfg) != nil || len(cfg.Profiles[0].Sources[0].Servers) != 1 || cfg.Profiles[0].Route == "" {
		t.Fatal("empty rules changed to all traffic")
	}
	encoded, err := toArchive([]byte(compact(data)))
	if err != nil {
		t.Fatal("export")
	}
	again, err := fromArchive(encoded)
	if err != nil || len(again["profiles"].([]object)) != 1 || len(again["stored"].([]object)) != 1 {
		t.Fatal("stored nodes became active")
	}
	a.Profiles[0]["routingProfileId"] = "route-missing"
	incomplete, err := fromArchive([]byte(compact(a)))
	if err != nil || len(incomplete["profiles"].([]object)) != 0 || len(incomplete["stored"].([]object)) != 1 {
		t.Fatal("route dependency bypassed")
	}
	a.Profiles = append(a.Profiles, a.Profiles[0])
	if _, err = fromArchive([]byte(compact(a))); err == nil {
		t.Fatal("duplicate identity")
	}
}

func TestSharedSourceWithIndependentFilters(t *testing.T) {
	user := rand.Text()
	nodes, err := parse("vless://" + user + "@example.org:443?security=tls&x-durev-block=russian&x-durev-type=" + user + "#Russia")
	if err != nil || len(nodes) != 1 || nodes[0].Parameters["x-durev-block"] != "russian" || nodes[0].Parameters["x-durev-type"] != "" {
		t.Fatal("unsafe or missing metadata")
	}
	a := emptyArchive()
	a.Nodes["node"] = object{"id": "node", "outbound": nodes[0].outbound, "compatibility_parameters": object{"x-durev-block": "russian"}}
	ref := "https://example.org/" + rand.Text()
	for _, id := range []string{"a", "b"} {
		a.Sources[id] = ref
		a.Profiles = append(a.Profiles, object{"id": id, "type": "subscription", "configs": []object{
			{"id": id, "sourceId": "src-shared", "filters": []object{{"field": "x-durev-block", "value": "russian", "exclude": id == "b"}},
				"servers": []object{{"id": "node", "name": "Russia"}}}}})
	}
	a.Library = []object{{"id": "src-shared", "name": "Library", "type": "subscription", "configs": []object{
		{"id": "a", "kind": "url", "servers": []object{{"id": "node", "name": "Russia"}}}}}}
	data, err := fromArchive([]byte(compact(a)))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte(compact(data))
	compactBindings(data)
	reduced := []byte(compact(data))
	if bytes.Count(reduced, []byte(ref)) != 1 {
		t.Fatal("duplicate shared material")
	}
	back, err := toArchive(reduced)
	if err != nil {
		t.Fatal(err)
	}
	var saved archive
	if json.Unmarshal(back, &saved) != nil || len(saved.Profiles) < 2 {
		t.Fatal("catalog")
	}
	rows := []object{}
	for i := range 2 {
		row := list(saved.Profiles[i], "configs")[0].(object)
		if len(list(row, "filters")) != 1 || flag(list(row, "filters")[0].(object), "exclude") != (i == 1) {
			t.Fatal("lost filter")
		}
		id := text(list(row, "servers")[0].(object), "id")
		if text(obj(saved.Nodes[id], "compatibility_parameters"), "x-durev-block") != "russian" {
			t.Fatal("lost category")
		}
		rows = append(rows, row)
	}
	if text(rows[0], "sourceId") == "" || text(rows[0], "sourceId") != text(rows[1], "sourceId") {
		t.Fatal("source split")
	}
	if len(saved.Library) != 1 || text(saved.Library[0], "id") != text(rows[0], "sourceId") || text(saved.Library[0], "name") != "Library" {
		t.Fatal("lost shared source")
	}
	var cfg config
	if json.Unmarshal(payload, &cfg) != nil {
		t.Fatal("projection")
	}
	cfg.Profiles[1].Sources[0].Servers[0].Filtered = true
	c, err := core.New(core.Config{}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	e := engine{core: c, up: &uplink{}}
	if err = e.apply(cfg); err != nil {
		t.Fatal(err)
	}
	if len(e.config.Profiles[0].Nodes) != 1 || len(e.config.Profiles[1].Nodes) != 0 {
		t.Fatal("filter crossed profiles")
	}
}

func TestOnlySources(t *testing.T) {
	a := emptyArchive()
	ref := "https://example.org/" + rand.Text()
	a.Sources["fresh"] = ref
	a.Sources["other"] = "https://example.org/" + rand.Text()
	a.Nodes["future"] = object{"id": "future", "unsupported": true}
	a.Library = []object{
		{"id": "src-url", "name": "Empty", "type": "subscription", "configs": []object{{"id": "fresh", "kind": "url", "servers": []object{}}}},
		{"id": "src-static", "name": "Future", "type": "subscription", "configs": []object{{"id": "local", "kind": "static", "servers": []object{{"id": "future"}}}}},
	}
	data, err := fromArchive([]byte(compact(a)))
	if err != nil || len(data["profiles"].([]object)) != 0 || len(data["stored"].([]object)) != 1 || len(data["library"].([]object)) != 1 {
		t.Fatal("standalone projection")
	}
	payload := []byte(compact(data))
	if bytes.Contains(payload, []byte(a.Sources["other"])) || validateTransfer(payload) != nil {
		t.Fatal("unselected source or invalid mobile config")
	}
	out, err := toArchive(payload)
	var back archive
	if err != nil || json.Unmarshal(out, &back) != nil || len(back.Profiles) != 0 || len(back.Library) != 2 || len(back.Nodes) != 1 || !bytes.Contains(out, []byte(ref)) {
		t.Fatal("return transfer")
	}
	a.Library = append(a.Library, a.Library[0])
	if _, err := fromArchive([]byte(compact(a))); err == nil {
		t.Fatal("duplicate id")
	}
}

func TestSyncOriginsSurviveFreshArchiveIDs(t *testing.T) {
	input := object{
		"profiles": []object{{"id": "vpn-home", "name": "Home", "route": "route-user", "sources": []object{}}},
		"sets":     []object{{"id": "route-user", "name": "User rules"}},
	}
	raw, err := toArchive([]byte(compact(input)))
	if err != nil || bytes.Contains(raw, []byte("syncOrigin")) {
		t.Fatal("manual export")
	}
	input["sync"] = true
	for i := 0; i < 2; i++ {
		raw, err = toArchive([]byte(compact(input)))
		if err != nil {
			t.Fatal(err)
		}
		converted, err := fromArchive(raw)
		if err != nil {
			t.Fatal(err)
		}
		for field, id := range map[string]string{"profiles": "vpn-home", "sets": "route-user"} {
			rows := converted[field].([]object)
			if len(rows) != 1 || text(rows[0], "syncOrigin") != id || text(rows[0], "id") == id {
				t.Fatal("origin missing or used directly as local ID", field)
			}
		}
	}
}

func TestHiddenBindingRetainsLocalDependency(t *testing.T) {
	a := emptyArchive()
	a.Library = []object{{"id": "source", "type": "subscription", "name": "Waiting", "configs": []object{
		{"id": "source-entry", "kind": "url", "servers": []object{}},
	}}}
	a.Profiles = []object{{"id": "work", "type": "subscription", "name": "Work", "configs": []object{
		{"id": "binding", "sourceId": "source", "kind": "url", "servers": []object{}},
	}}}
	a.Sources["source-entry"] = "https://example.invalid/"
	a.Sources["binding"] = a.Sources["source-entry"]
	data, err := fromArchive([]byte(compact(a)))
	if err != nil {
		t.Fatal(err)
	}
	saved := data["stored"].([]object)[0]
	source := data["library"].([]object)[0]
	if !saved["dependencies"].(map[string]bool)["s:"+text(source, "id")] || text(saved, "syncOrigin") != "p:work" {
		t.Fatal("missing source of a stored-only profile")
	}
}
