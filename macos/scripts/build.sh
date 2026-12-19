#!/bin/sh
# Build only. Never register a system job or run Installer here.
set -eu
umask 022
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || { echo "Requires macOS on Apple Silicon" >&2; exit 1; }
mkdir -p build dist
xray=${XRAY_BIN:-"$root/build/engines/xray"}
openvpn=${OPENVPN_BIN:-"$root/build/engines/openvpn"}
check_engine() {
    [ -f "$1" ] && [ "$(shasum -a 256 "$1" | cut -d ' ' -f1)" = "$2" ] || {
        echo "Missing or unexpected $3 build. Check macos/README.md." >&2
        exit 1
    }
}
check_engine "$xray" cefefd825aa5cf72b655b271618719f71f180aa7726b708a66031aa89fc6ef95 Xray
check_engine "$openvpn" 325ed41a10e382acb0822094370f6481be5500aa112e03caa8e91215eb8a58cd OpenVPN
for file in macos/Installer/preinstall macos/Installer/postinstall; do sh -n "$file"; done
plutil -lint macos/App/Info.plist macos/Service/ru.hvpn.desktop.plist
channel=release/channel.properties
version=$(sed -n 's/^version=//p' "$channel")
build=$(sed -n 's/^build=//p' "$channel")
key=$(sed -n 's/^publicKey=//p' "$channel")
test -n "$version" && test -n "$key" && test "$build" -gt 0 || exit 1
stage=$(mktemp -d "$root/build/package.XXXXXXXX")
payload="$stage/payload"
app="$payload/Applications/Hvpn.app"
daemon="$payload/Library/PrivilegedHelperTools/ru.hvpn.desktop"
icons="$stage/Hvpn.iconset"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$daemon" "$payload/Library/LaunchDaemons" "$icons" "$stage/scripts"
install -m 644 macos/App/Info.plist "$app/Contents/"
plutil -insert CFBundleShortVersionString -string "$version" "$app/Contents/Info.plist"
plutil -insert CFBundleVersion -string "$build" "$app/Contents/Info.plist"
plutil -insert HvpnUpdatePublicKey -string "$key" "$app/Contents/Info.plist"
install -m 644 macos/Service/ru.hvpn.desktop.plist "$payload/Library/LaunchDaemons/"
install -m 755 macos/Installer/preinstall macos/Installer/postinstall "$stage/scripts/"
/usr/bin/python3 -IBS macos/scripts/bundle.py "$app/Contents/Resources"
/usr/bin/sips -Z 120 macos/Assets/Hvpn.png --out "$app/Contents/Resources/Web/brand.png" >/dev/null
install -m 644 "$app/Contents/Resources/management.pyz" "$daemon/management.pyz"
install -m 755 "$xray" "$daemon/xray"
install -m 755 "$openvpn" "$daemon/openvpn"
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" macos/Assets/Hvpn.png --out "$icons/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -z "$double" "$double" macos/Assets/Hvpn.png --out "$icons/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil -c icns -o "$app/Contents/Resources/Hvpn.icns" "$icons"
echo "Compiling Hvpn $version"
MACOSX_DEPLOYMENT_TARGET=14.0 CGO_ENABLED=1 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$daemon/hvpn-service" ./cmd/hvpn-desktop
install -m 755 "$daemon/hvpn-service" "$app/Contents/MacOS/hvpnctl"
xcrun swiftc -sdk "$(xcrun --sdk macosx --show-sdk-path)" -module-cache-path "$root/build/ModuleCache" \
    -swift-version 5 -parse-as-library -target arm64-apple-macosx14.0 -O -o "$app/Contents/MacOS/Hvpn" macos/App/*.swift
for binary in "$daemon/hvpn-service" "$app/Contents/MacOS/hvpnctl" "$app"; do
    codesign --force --timestamp=none --sign - "$binary"
done
codesign --verify --deep --strict "$app"
for binary in "$daemon/hvpn-service" "$daemon/openvpn" "$daemon/xray"; do
    codesign --verify --strict "$binary"
done
# Prevent Installer from relocating the application into a build or backup directory.
pkgbuild --analyze --root "$payload" "$stage/components.plist"
[ "$(plutil -extract 0.RootRelativeBundlePath raw "$stage/components.plist")" = Applications/Hvpn.app ]
plutil -replace 0.BundleIsRelocatable -bool false "$stage/components.plist"
plutil -replace 0.BundleOverwriteAction -string upgrade "$stage/components.plist"
pkgbuild --root "$payload" --identifier ru.hvpn.desktop.installer --version "$version" \
    --component-plist "$stage/components.plist" --scripts "$stage/scripts" \
    --ownership recommended --install-location / "$stage/component.pkg"
# Preserve permissions of shared parents such as /Applications and /Library.
# The installer explicitly sets modes only on its own files and directories.
pkgutil --expand "$stage/component.pkg" "$stage/package"
sed -i '' 's/overwrite-permissions="true"/overwrite-permissions="false"/' "$stage/package/PackageInfo"
grep -q 'overwrite-permissions="false"' "$stage/package/PackageInfo"
pkgutil --flatten "$stage/package" "$stage/Hvpn.pkg"
sh macos/scripts/verify.sh "$stage/Hvpn.pkg" "$app"
for artifact in Hvpn.app Hvpn.pkg; do
    [ ! -L "dist/$artifact" ] || exit 1
    if [ -e "dist/$artifact" ]; then mv "dist/$artifact" "$stage/previous-$artifact"; fi
done
mv "$app" dist/Hvpn.app
mv "$stage/Hvpn.pkg" dist/Hvpn.pkg
codesign --verify --deep --strict dist/Hvpn.app
(cd dist && shasum -a 256 Hvpn.pkg > Hvpn.pkg.sha256)
printf 'Built %s/dist/Hvpn.app and %s/dist/Hvpn.pkg\n' "$root" "$root"
