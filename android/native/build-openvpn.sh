#!/bin/sh
# Build stock OpenVPN from source with Android management file descriptor support.
set -eu
cd "$(dirname "$0")/.."
if [ "$#" -eq 0 ]; then
    sh native/build-openvpn.sh arm64-v8a
    exec sh native/build-openvpn.sh armeabi-v7a
fi
abi=$1
. ./native/toolchain.sh
dest="$PWD/app/build/generated/openvpn/$abi"
mkdir -p build/ovpn "$dest"
cd build/ovpn
download() {
    if [ ! -f "$1" ]; then
        curl --retry 3 -fsSL "$2" -o "$1.$abi.tmp"
        mv "$1.$abi.tmp" "$1"
    fi
    echo "$3  $1" | shasum -a 256 -c -
}
download openvpn.tar.gz https://github.com/OpenVPN/openvpn/releases/download/v2.7.10/openvpn-2.7.10.tar.gz 0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63
download mbed.tar.bz2 https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2 bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b
# Share only verified archives. Never reuse objects or generated headers across ABIs.
work=$(mktemp -d "$PWD/$abi.XXXXXX")
trap 'rm -rf "$work"' EXIT
cd "$work"
tar -xjf ../mbed.tar.bz2
tar -xzf ../openvpn.tar.gz
tls="$PWD/mbedtls-3.6.8"
export CFLAGS="-O2 -fPIC -fstack-protector-strong"
make -C "$tls" -j6 lib
export CPPFLAGS="-I$tls/include" LDFLAGS="-L$tls/library -Wl,-z,max-page-size=16384 -Wl,-z,relro,-z,now"
# Use the same relocation format as the Go PIE on older 32-bit systems.
if [ "$abi" = armeabi-v7a ]; then
    export LDFLAGS="$LDFLAGS -Wl,--pack-dyn-relocs=android"
fi
export MBEDTLS_CFLAGS="$CPPFLAGS" MBEDTLS_LIBS="-L$tls/library -lmbedtls -lmbedx509 -lmbedcrypto"
export PKG_CONFIG_LIBDIR=/nonexistent ROUTE=/system/bin/false IFCONFIG=/system/bin/false
# The release tarball must not inherit Git metadata from the enclosing app.
export GIT_CEILING_DIRECTORIES="$PWD"
cd openvpn-2.7.10
# Upstream ships TARGET_ANDROID but the autotools Linux branch selects
# libcap-ng and host netlink. Android gets its fd from the management socket.
python3 - <<'PY'
from pathlib import Path
h=Path("config.h.in")
h.write_text(h.read_text().replace("#undef TARGET_LINUX","#undef TARGET_ANDROID"))
p=Path("configure")
s=p.read_text().replace('#define TARGET_LINUX 1','#define TARGET_ANDROID 1').replace('have_sitnl="yes"', 'have_sitnl="no"').replace('pkg_config_required="yes"', 'pkg_config_required="no"')
s=s.replace('*-*-linux*)\n\npkg_failed=no','*-*-linux-gnu*)\n\npkg_failed=no')
p.write_text(s)
PY
./configure --host="$triple" --with-crypto-library=mbedtls --disable-lzo --disable-lz4 --enable-comp-stub \
    --disable-dco --disable-dns-updown-by-default --disable-plugins --disable-plugin-auth-pam --disable-plugin-down-root \
    --disable-dependency-tracking --disable-unit-tests --disable-ntlm --disable-debug --disable-port-share
grep -q '^#define TARGET_ANDROID 1' config.h
make -C src/compat -j6
make -C src/openvpn -j6 openvpn
llvm-strip -o "$dest/libopenvpn.so" src/openvpn/openvpn

