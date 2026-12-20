"""Package only the allowlisted UI and catalogue modules, without a JS runtime dependency."""
from pathlib import Path
import re
import sys
import zipfile

root = Path(__file__).resolve().parents[1]
resources = Path(sys.argv[1])
licenses = resources / "Licenses"
licenses.mkdir(exist_ok=True)
for name in ("amneziawg-go.txt", "blake3.txt", "btree.txt", "cpuid.txt", "golang-x.txt", "quic-go.txt", "yaml.txt"):
    (licenses / name).write_bytes((root.parent / "android/app/src/live/assets/licenses" / name).read_bytes())
web = resources / "Web"
web.mkdir(exist_ok=True)
for name in ("index.html", "styles.css"):
    (web / name).write_bytes((root / "Web" / name).read_bytes())
# WebKit does not load ES modules from file: on all supported macOS versions.
app = (root / "Web/app.js").read_text()
app = app.replace('/* embedded service catalog */ null', (root.parent / "internal/sitecheck/services.json").read_text())
app = app.replace('/* embedded protocols */ []', (root / "Web/protocols.json").read_text())
def module(match):
    names, src = match.groups()
    body = (root / "Web" / src).read_text()
    body = re.sub(r"^export ", "", body, flags=re.MULTILINE)
    return "const {" + names + "} = (() => {\n" + body + "\nreturn {" + names + "};\n})();"
bundle, count = re.subn(r"^import \{(.*)\} from '\./([\w-]+\.js)';$", module, app, flags=re.MULTILINE)
assert count == 3
(web / "panel.js").write_text("'use strict';\n(() => {\n" + bundle + "\n})();\n")
with zipfile.ZipFile(resources / "management.pyz", "w") as archive:
    for name in ("__main__", "engines", "private_storage", "subscriptions", "subscription_catalog",
                 "h_vpn_ip_mode", "source_library", "h_vpn_probes", "h_vpn_store", "h_vpn_geodata", "transfer", "import_menu", "catalog_sync"):
        source = (root / "Management" / (name + ".py")).read_bytes()
        compile(source, name, "exec")
        archive.writestr(name + ".py", source)
