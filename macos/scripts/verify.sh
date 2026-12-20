#!/bin/sh
# Read-only verification of the signed artifacts inside a local installer.
# Never invoke installer, launchctl, the package scripts or any engine.
set -eu
cd "$(dirname "$0")/../.."
root=$PWD
pkg=${1:-dist/Hvpn.pkg}
app=${2:-dist/Hvpn.app}
mkdir -p build
work=$(mktemp -d "$PWD/build/verify.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
pkgutil --expand-full "$pkg" "$work/package"
cd "$work/package"
grep -q 'identifier="ru.hvpn.desktop.installer"' PackageInfo
grep -q 'relocatable="false"' PackageInfo
grep -q 'overwrite-permissions="false"' PackageInfo
for script in preinstall postinstall; do
    test -x "Scripts/$script"
    sh -n "Scripts/$script"
    cmp "Scripts/$script" "$root/macos/Installer/$script"
done
service=Library/PrivilegedHelperTools/ru.hvpn.desktop
plist=Library/LaunchDaemons/ru.hvpn.desktop.plist
[ "$(plutil -extract Label raw "Payload/$plist")" = ru.hvpn.desktop ]
[ "$(plutil -extract ProgramArguments.0 raw "Payload/$plist")" = "/$service/hvpn-service" ]
[ "$(plutil -extract ProgramArguments.1 raw "Payload/$plist")" = service ]
cmp "$root/macos/Service/ru.hvpn.desktop.plist" "Payload/$plist"
codesign --verify --deep --strict Payload/Applications/Hvpn.app
lsbom Bom > "$work/files"
for path in "$service/hvpn-service" "$service/openvpn" "$service/xray"; do
    awk -v file="./$path" '$1 == file && $2 == 100755 && $3 == "0/0" { ok=1 } END { exit !ok }' "$work/files"
    codesign --verify --strict "Payload/$path"
done
awk -v file="./$plist" '$1 == file && $2 == 100644 && $3 == "0/0" { ok=1 } END { exit !ok }' "$work/files"
if find Payload -type l | grep -q .; then exit 1; fi
# Refuse to ship any unplanned payload, including local profile data.
find Payload -type f ! -name '._*' | LC_ALL=C sort > "$work/actual"
cat > "$work/expected" <<EOF
Payload/Applications/Hvpn.app/Contents/Info.plist
Payload/Applications/Hvpn.app/Contents/MacOS/Hvpn
Payload/Applications/Hvpn.app/Contents/MacOS/hvpnctl
Payload/Applications/Hvpn.app/Contents/Resources/Hvpn.icns
Payload/Applications/Hvpn.app/Contents/Resources/Licenses/amneziawg-go.txt
Payload/Applications/Hvpn.app/Contents/Resources/Licenses/blake3.txt
Payload/Applications/Hvpn.app/Contents/Resources/Licenses/btree.txt
Payload/Applications/Hvpn.app/Contents/Resources/Licenses/cpuid.txt
Payload/Applications/Hvpn.app/Contents/Resources/Licenses/golang-x.txt
Payload/Applications/Hvpn.app/Contents/Resources/Licenses/quic-go.txt
Payload/Applications/Hvpn.app/Contents/Resources/Licenses/yaml.txt
Payload/Applications/Hvpn.app/Contents/Resources/Web/brand.png
Payload/Applications/Hvpn.app/Contents/Resources/Web/index.html
Payload/Applications/Hvpn.app/Contents/Resources/Web/panel.js
Payload/Applications/Hvpn.app/Contents/Resources/Web/styles.css
Payload/Applications/Hvpn.app/Contents/Resources/management.pyz
Payload/Applications/Hvpn.app/Contents/_CodeSignature/CodeResources
Payload/$plist
Payload/$service/hvpn-service
Payload/$service/management.pyz
Payload/$service/openvpn
Payload/$service/xray
EOF
cmp Payload/Applications/Hvpn.app/Contents/Resources/management.pyz "Payload/$service/management.pyz"
diff -u "$work/expected" "$work/actual"
cd "$root"
diff -qr "$app" "$work/package/Payload/Applications/Hvpn.app"
echo "Verified app, helper, engines, scripts, permissions and package contents."
