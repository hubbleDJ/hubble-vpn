#!/bin/sh
# Build a PIE for nativeLibraryDir. Android/arm requires an external linker.
set -eu
cd "$(dirname "$0")/.."
abi=${1:?Specify the Android ABI}
. ./native/toolchain.sh
dest="$PWD/app/build/generated/hvpn/$abi"
mkdir -p "$dest"
cd engine
export GOOS=android
case "$abi" in
    arm64-v8a)
        export GOARCH=arm64 CGO_ENABLED=0
        set -- -ldflags='-s -w' ;;
    armeabi-v7a)
        export GOARCH=arm GOARM=7 CGO_ENABLED=1
        # Keep DNS in the Go network stack as on ARM64. Use Android packed
        # relocations rather than RELR for older 32-bit vendor loaders.
        set -- -tags=netgo,osusergo -ldflags='-s -w -extldflags=-Wl,-z,max-page-size=16384,--pack-dyn-relocs=android' ;;
esac
exec go build -mod=readonly -trimpath "$@" -o "$dest/libhvpn.so" .
