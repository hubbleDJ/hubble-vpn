#!/bin/sh
set -eu
cd "$(dirname "$0")/../.."
mkdir -p build
work=$(mktemp -d "$PWD/build/frost.XXXXXXXX")
app="$work/Preview.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$work/account"
cp dist/Hvpn.app/Contents/Info.plist "$app/Contents/"
plutil -replace CFBundleIdentifier -string "ru.hvpn.preview.frost" "$app/Contents/Info.plist"
/usr/bin/python3 -IBS macos/scripts/bundle.py "$app/Contents/Resources"
sips -Z 120 macos/Assets/Hvpn.png --out "$app/Contents/Resources/Web/brand.png" >/dev/null
xcrun swiftc -sdk "$(xcrun --show-sdk-path)" -module-cache-path "$PWD/build/ModuleCache" \
    -D PREVIEW_TEST -swift-version 5 -parse-as-library -target arm64-apple-macosx14.0 -o "$app/Contents/MacOS/Hvpn" \
    macos/App/*.swift macos/Tests/FrostPreview.swift
HOME="$work/account" "$app/Contents/MacOS/Hvpn" "${1:-$work}"
echo "${1:-$work}"
