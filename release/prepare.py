"""Create signed GitHub release assets locally. Never modifies Git or GitHub."""
import base64
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CHANNEL = dict(row.split("=", 1) for row in (ROOT / "release/channel.properties").read_text().splitlines())
VERSION, BUILD = CHANNEL["version"], CHANNEL["build"]
KEY = Path.home() / ".config/hubble-vpn/release.pem"


def identity():
    if KEY.is_symlink() or KEY.stat().st_mode & 0o077:
        raise SystemExit("Signing key must be owner-only.")
    pub = subprocess.check_output(["openssl", "pkey", "-in", KEY, "-pubout", "-outform", "DER"])
    if pub != base64.b64decode(CHANNEL["publicKey"], validate=True):
        raise SystemExit("Signing key does not match the update channel.")


def manifest(mac, android):
    fields = ["hvpn-v1", VERSION, BUILD]
    for file in (mac, android):
        size = file.stat().st_size
        if not 0 < size <= 128 * 1024**2:
            raise SystemExit("Unexpected artifact size")
        digest = hashlib.sha256()
        with file.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024**2), b""):
                digest.update(chunk)
        fields += [str(size), digest.hexdigest()]
    payload = "|".join(fields).encode("ascii")
    signature = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", KEY], input=payload)
    return payload + b"\n" + base64.b64encode(signature) + b"\n"


def main():
    identity()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", VERSION) or not 1 <= int(BUILD) <= 2100000000:
        raise SystemExit("Invalid version or build number")
    pkg = ROOT / "dist/Hvpn.pkg"
    app = ROOT / "dist/Hvpn.app"
    with (app / "Contents/Info.plist").open("rb") as f:
        info = plistlib.load(f)
    if (info["CFBundleShortVersionString"], info["CFBundleVersion"], info["HvpnUpdatePublicKey"]) != (
            VERSION, BUILD, CHANNEL["publicKey"]):
        raise SystemExit("Rebuild macOS first.")
    subprocess.run(["sh", "macos/scripts/verify.sh", pkg, app], cwd=ROOT, check=True)
    apkdir = ROOT / "android/app/build/outputs/apk/live/release"
    meta = json.loads((apkdir / "output-metadata.json").read_text())
    item, = meta["elements"]
    if (meta["applicationId"], item["versionCode"], item["versionName"]) != ("dev.hvpn", int(BUILD), VERSION):
        raise SystemExit("Rebuild Android first.")
    apk = apkdir / "app-live-release.apk"
    sdk = Path(os.environ.get("ANDROID_HOME", Path.home() / "Library/Android/sdk"))
    tools = max((x for x in (sdk / "build-tools").iterdir() if (x/"apksigner").is_file()),
                key=lambda x: tuple(int(n) for n in re.findall(r"\d+", x.name)))
    subprocess.run([tools / "apksigner", "verify", apk], check=True)
    badging = subprocess.check_output([tools / "aapt2", "dump", "badging", apk], text=True)
    if (f"package: name='dev.hvpn' versionCode='{BUILD}' versionName='{VERSION}'" not in badging
            or "application-debuggable" in badging):
        raise SystemExit("APK does not match the release channel")
    dest = ROOT / "dist" / ("v" + VERSION)
    with tempfile.TemporaryDirectory(dir=ROOT / "build") as tmp:
        tmp = Path(tmp)
        mac = tmp / "Hubble-VPN-macOS-arm64.pkg"
        android = tmp / "Hubble-VPN-Android-arm64.apk"
        shutil.copyfile(pkg, mac)
        shutil.copyfile(apk, android)
        (tmp / "hvpn-update.txt").write_bytes(manifest(mac, android))
        dest.mkdir(exist_ok=True)
        for file in tmp.iterdir():
            file.replace(dest / file.name)
    print("Release assets prepared in", dest.relative_to(ROOT))


if __name__ == "__main__":
    main()
