#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
work=$(mktemp -d "$PWD/build/preview.XXXXXXXX")
app="$work/Preview.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$work/account/.hvpn/bundle-aaaaaaaaaaaaaaaaaaaaaaaa"
cp dist/Hvpn.app/Contents/Info.plist "$app/Contents/"
cp dist/Hvpn.app/Contents/MacOS/hvpnctl "$app/Contents/MacOS/"
cp -R dist/Hvpn.app/Contents/Resources/ "$app/Contents/Resources/"
plutil -replace CFBundleIdentifier -string ru.hvpn.preview.test "$app/Contents/Info.plist"
cat > "$work/account/.hvpn/store.json" <<'JSON'
{"revision":7,"sources":{},"nodes":{},"state":{"version":2,"knownNetworks":[{"name":"Офис","ssid":"Office"},{"name":"Мастерская","gateway":"192.168.10.1","subnet":"192.168.10.0/24"}],"profiles":[{"id":"work","name":"Рабочий","type":"openvpn","configs":[{"id":"work0","name":"Демо"}],"authMode":"otp","routing":{"proxy":["test.invalid"]}},{"id":"ai","name":"AI","type":"subscription"},{"id":"personal","name":"Личный","type":"subscription"},{"id":"home","name":"Дом","type":"openvpn"},{"id":"test","name":"Тестовый","type":"subscription"},{"id":"general","type":"direct"}]},"imports":{"work0":{"folder":"bundle-aaaaaaaaaaaaaaaaaaaaaaaa","selected_file":"profile.ovpn"}}}
JSON
printf 'client\nremote vpn.invalid\nauth-user-pass\n' > "$work/account/.hvpn/bundle-aaaaaaaaaaaaaaaaaaaaaaaa/profile.ovpn"
xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -module-cache-path "$PWD/build/ModuleCache" \
    -D PREVIEW_TEST -swift-version 5 -parse-as-library -target arm64-apple-macosx14.0 -o "$app/Contents/MacOS/Hvpn" \
    macos/App/*.swift macos/Tests/Preview.swift
if [ "${HVPN_TEST_WINDOW:-}" = 1 ]; then
    # Start with the default WindowGroup even if a previous preview closed its only window.
    HOME="$work/account" "$app/Contents/MacOS/Hvpn" -ApplePersistenceIgnoreState YES
    echo "$work/titlebar.png"
    exit 0
fi
before=$(shasum -a 256 "$work/account/.hvpn/store.json")
ulimit -c 0
HOME="$work/account" "$app/Contents/MacOS/Hvpn" "$work/window.png"
test -s "$work/window.png.ok"
if [ "${HVPN_TEST_STATUS_MENU:-}" = 1 ] && [ "${HVPN_TEST_MENU_POINTER:-}" != 1 ]; then
    test -s "$work/menu.png"
    test -s "$work/menu-light.png"
fi
[ "$before" = "$(shasum -a 256 "$work/account/.hvpn/store.json")" ]
/usr/bin/python3 -IBS -c 'import json,sys; profiles=json.load(open(sys.argv[1]))["state"]["profiles"]; assert profiles[0]["type"]=="bypass"; p=next(row for row in profiles if row["id"]=="work"); assert p["autoConnect"] and p["name"]=="Демо-профиль"' "$work/account/.hvpn-desktop/store.json"
/usr/bin/python3 -IBS - "$work/account/.hvpn-desktop/store.json" <<'PYROUTES'
import json,sys
with open(sys.argv[1]) as f:
    profiles={p["id"]:p for p in json.load(f)["state"]["profiles"]}
assert profiles["work"]["routing"]["proxy"]==["test.invalid"]
assert not profiles["work"].get("routingProfileId")
assert profiles["personal"]["routingProfileId"].startswith("route-")
assert profiles["personal"]["routing"]["proxy"]==["192.168.2.0/24"]
assert not profiles["personal"]["customRouting"]["proxy"]
duplicate=next(p for p in profiles.values() if p["name"]=="Личный · копия")
filters=profiles["personal"]["networkFilters"]
assert filters==duplicate["networkFilters"] and len(filters)==2
assert not filters[0].get("exclude") and filters[1]["exclude"]
assert duplicate["routing"]["proxy"]==["domain_suffix:copy.example.org"]
assert not duplicate.get("routingProfileId") and not duplicate["autoConnect"]
PYROUTES
echo "$work/window.png"
