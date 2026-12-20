"""Catalogue adapter executed as the user, never as the privileged broker.

A read of the previous installation is strictly passive. The *first write*
creates a private desktop snapshot. No HTTP listener or legacy daemon.
"""
import fcntl
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from contextlib import contextmanager

from engines import _read_regular, private_write
from h_vpn_store import HvpnStore, HvpnError, ident, validate_state, parse_private_nodes
from source_library import create, update_subscription
from h_vpn_geodata import GeoDataUpdater
from subscription_catalog import fetch_subscription_bytes
from private_storage import private_json

home = Path(os.environ["HOME"]).resolve()
old, desktop = home / ".hvpn", home / ".hvpn-desktop"
engines = Path(sys.argv[0]).resolve().parent


def read_source(directory):
    if directory.is_symlink() or (directory / "store.json").is_symlink():
        raise HvpnError("Недопустимый путь к каталогу профилей")
    store = HvpnStore(directory, readonly=True)
    if not store.initialized:
        store.state = validate_state({"version": 2, "profiles": [
            {"id": "general", "name": "Общий", "type": "direct"}]})
    return store


def seed():
    if (desktop / "store.json").exists():
        return
    source = read_source(old)
    # Copy only referenced snapshots. No logs, sockets, PIDs or runtime files.
    with tempfile.TemporaryDirectory(dir=desktop) as tmp:
        stage = Path(tmp)
        refs = list(source.imports.values())
        refs.extend(item["bundle"] for item in source.library.values() if item.get("bundle"))
        for ref in refs:
            bundle = old / ref["folder"]
            if (bundle.parent != old or bundle.is_symlink()
                    or not re.fullmatch(r"bundle-[a-f0-9]{24}", bundle.name)):
                raise HvpnError("Не удалось перенести комплект OpenVPN")
            target = stage / bundle.name
            ref["folder"] = bundle.name
            if target.exists():
                continue
            for file in bundle.iterdir():
                if re.fullmatch(r"profile\.ovpn|manifest\.json|credential-\d+\.bin", file.name):
                    private_write(target / file.name, _read_regular(file, 8 << 20))
        if (old / "last_connections.json").exists():
            private_write(stage / "last_connections.json", _read_regular(old / "last_connections.json", 1 << 20))
        geo = old / "geodata"
        if (geo / "status.json").exists() and geo.resolve() == geo:
            data = _read_regular(geo / "status.json", 65536)
            version = json.loads(data).get("version", "")
            if re.fullmatch(r"[a-f0-9]{64}", version):
                for name in ("geosite.dat", "geoip.dat"):
                    rel = Path("geodata") / "versions" / version / name
                    if (old / rel).resolve() != old / rel:
                        raise HvpnError("Недопустимый путь к базам Geo")
                    private_write(stage / rel, _read_regular(old / rel, 100 << 20))
                private_write(stage / "geodata/status.json", data)
        for path in stage.iterdir():
            dst = desktop / path.name
            if dst.is_symlink():
                raise HvpnError("Недопустимый путь в каталоге Hvpn")
            if not dst.exists():
                os.rename(path, dst)
        private_json(desktop / "store.json", dict(state=source.state, revision=source.revision,
                     nodes=source.nodes, imports=source.imports, sources=source.sources, customKeys=source.customKeys,
                     library=source.library))


@contextmanager
def editor():
    desktop.mkdir(mode=0o700, exist_ok=True)
    if desktop.is_symlink() or desktop.stat().st_uid != os.getuid():
        raise HvpnError("Проверь владельца каталога Hvpn")
    os.chmod(desktop, 0o700)
    fd = os.open(desktop / ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        seed()
        yield HvpnStore(desktop)
    finally:
        os.close(fd)


def run(q):
    op = q["op"]
    b = q.get("data") or {}
    result = {}
    if op == "preview-source":
        store = read_source(desktop if (desktop / "store.json").exists() else old)
        body = fetch_subscription_bytes(b["url"]) if b.get("url") else b["key"].encode("utf-8")
        rows = parse_private_nodes(body)
        result = rows.preview() if hasattr(rows, 'preview') else dict(available=len(rows))
    elif op == "read":
        store = read_source(desktop if (desktop / "store.json").exists() else old)
    elif op in ("save-source", "refresh-source"):
        store, result = update_subscription(editor, b, op == "refresh-source",
                                            fetch_subscription_bytes, parse_private_nodes)
    elif op == "refresh":
        pid, cid = ident(b.get("profileId")), ident(b.get("configId"))
        with editor() as store:
            _, cfg = store.config(pid, cid)
            url = store.sources.get(cid)
            if not url:
                raise HvpnError("Добавь ссылку на подписку")
        # No catalogue lock held across DNS, TLS or subscription parsing.
        try:
            rows = parse_private_nodes(url.encode() if cfg["kind"] == "vless" else fetch_subscription_bytes(url))
        except Exception:
            raise HvpnError("Не удалось обновить подписку. Прежняя версия сохранена.") from None
        with editor() as store:
            profile, cfg = store.config(pid, cid)
            if store.sources.get(cid) != url:
                raise HvpnError("Ссылка изменилась во время обновления")
            store.merge_source(profile, cfg, rows)
            store.revision += 1
            store.save()
            result["serverCount"] = len(rows)
    elif op == "geo":
        with editor() as store:
            catalog = store.state["geoCatalog"]
        result = GeoDataUpdater(engines, desktop / "geodata").refresh(catalog)
        store = read_source(desktop)
    else:
        with editor() as store:
            revision = b.get("revision")
            if op == "state":
                store.replace_state(b.get("state"), revision)
            elif op == "create-source":
                create(store, b)
            elif op == "copy-profile":
                store.copy_profile(b.get("profileId"), b.get("newProfileId"), b.get("name"), revision)
            elif op == "source":
                store.set_source(ident(b.get("profileId")), ident(b.get("configId")), b.get("url"))
            elif op == "import":
                store.import_files(ident(b.get("profileId")), ident(b.get("configId")), b.get("files"), b.get("consent"))
            elif op == "vless":
                store.import_vless(ident(b.get("profileId")), ident(b.get("configId")), b.get("key"),
                                   b.get("name"), revision,
                                   create_profile_name=b.get("createProfileName"))
            elif op == "vless/batch":
                store.import_vless_batch(ident(b.get("profileId")), b.get("configs"), revision,
                                         create_profile_name=b.get("createProfileName"))
            elif op == "routes":
                pid,cid = ident(b["profileId"]),ident(b["configId"])
                if revision != store.revision:
                    raise HvpnError("Профиль изменился. Подключись снова для импорта маршрутов.")
                store.import_server_rules_once(pid, cid, b["metadata"], bundle_folder=store.imports[cid]["folder"])
            elif op == "username":
                store.set_username(ident(b.get("profileId")), b.get("username"))
            elif op != "seed":
                raise HvpnError("Недоступная операция")
    geo = GeoDataUpdater(engines, store.directory / "geodata")
    return dict(state=store.public_state(), revision=store.revision, result=result,
                geo=geo.snapshot(store.state["settings"]["geoRefreshHours"]))


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1:] == ['--transfer']:
        try:
            import transfer
            transfer.run(read_source(desktop if (desktop / "store.json").exists() else old),
                         editor, Path(os.environ['HVPN_ROUTING_FILE']))
        except Exception:
            sys.exit(1)
        sys.exit(0)
    try:
        reply = run(json.load(sys.stdin))
    except HvpnError as exc:
        reply = {"error": str(exc)[:400]}
    except Exception:
        reply = {"error": "Не удалось обработать каталог. Проверь данные профиля и доступ к файлам."}
    json.dump(reply, sys.stdout, ensure_ascii=False, allow_nan=False)
