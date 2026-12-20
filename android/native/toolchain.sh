# Sourced from android/ by both native builds. Target the oldest supported API.
case "$abi" in
    arm64-v8a) triple=aarch64-linux-android ;;
    armeabi-v7a) triple=armv7a-linux-androideabi ;;
    *) echo "Unsupported Android ABI: $abi" >&2; exit 1 ;;
esac
ndk="${ANDROID_NDK_HOME:-$PWD/build/ovpn/ndk}"
if [ ! -d "$ndk" ]; then
    for candidate in "$PWD/build/ovpn"/toolchain/*.app/Contents/NDK "${ANDROID_HOME:-/nonexistent}"/ndk/*; do
        if [ -d "$candidate/toolchains" ]; then ndk="$candidate"; fi
    done
fi
case "$(uname)" in Darwin) host=darwin-x86_64;; Linux) host=linux-x86_64;; esac
tools="$ndk/toolchains/llvm/prebuilt/$host/bin"
export PATH="$tools:$PATH"
export CC="$tools/${triple}28-clang" AR=llvm-ar RANLIB=llvm-ranlib STRIP=llvm-strip
[ -x "$CC" ] || { echo 'Set ANDROID_NDK_HOME to an installed NDK (r30)' >&2; exit 1; }
