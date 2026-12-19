"""Prepare the independent, data-only service catalog. No network or Git operations."""
import base64
import json
import subprocess
from prepare import ROOT, KEY, identity


def main():
    identity()
    folder = ROOT / "internal/sitecheck"
    raw = (folder / "services.json").read_bytes()
    if not (0 < len(raw) <= 32768 and json.loads(raw)["revision"] > 0):
        raise ValueError("Invalid service catalog")
    signature = subprocess.check_output(
        ["openssl", "dgst", "-sha256", "-sign", KEY], input=b"hubble-services-v1\n" + raw)
    envelope = {key: base64.b64encode(data).decode("ascii")
                for key, data in (("payload", raw), ("signature", signature))}
    (folder / "services.signed.json").write_text(json.dumps(envelope) + "\n")


if __name__ == "__main__":
    main()
