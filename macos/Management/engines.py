from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import shlex
import stat
import zipfile

class EngineError(RuntimeError):
    pass


MAX_PROFILE = 2 * 1024 * 1024
MAX_SECRET = 8 * 1024 * 1024
MAX_PACKAGE = 32 * 1024 * 1024
FILE_OPTIONS = {"ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "extra-certs", "pkcs12"}
INLINE_OPTIONS = FILE_OPTIONS - {"pkcs12", "extra-certs"}
# Deliberately an allowlist: unknown new directives require review before root
# OpenVPN may consume them. In particular, scripts, plugins, include/config,
# management, output paths, daemon/chroot/user, setenv and proxies are absent.
SAFE_OPTIONS = {
    "client", "remote", "remote-random", "proto", "dev", "dev-type",
    "nobind", "bind", "port", "lport", "persist-key", "persist-tun", "resolv-retry",
    "reneg-sec", "reneg-bytes", "reneg-pkts", "verb", "mute", "mute-replay-warnings",
    "cipher", "data-ciphers", "data-ciphers-fallback", "auth", "auth-nocache", "auth-user-pass",
    "verify-x509-name", "remote-cert-tls", "remote-cert-ku", "remote-cert-eku", "tls-version-min",
    "tls-version-max", "tls-cipher", "tls-ciphersuites", "tls-timeout", "hand-window", "tran-window",
    "key-direction", "explicit-exit-notify", "route", "route-ipv6", "route-metric", "route-delay",
    "route-gateway", "route-ipv6-gateway", "pull", "route-method",
    "connect-retry", "connect-retry-max", "connect-timeout", "server-poll-timeout", "float",
    "ping", "ping-restart", "ping-exit", "keepalive", "sndbuf", "rcvbuf", "tun-mtu", "link-mtu",
    "mssfix", "fragment", "fast-io", "tcp-nodelay", "topology", "ifconfig", "ifconfig-ipv6",
    "compress", "comp-lzo", "allow-compression", "tls-client", "remote-cert-tls", "dhcp-option",
} | FILE_OPTIONS


def private_write(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(path.parent, 0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _inside(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root.resolve())
        return True
    except (ValueError, OSError):
        return False


def _safe_name(name: str) -> bool:
    return bool(name) and not name.startswith(("/", "\\")) and "\x00" not in name and ".." not in PurePosixPath(name.replace("\\", "/")).parts and not re.match(r"^[A-Za-z]:", name)


def _read_regular(path: Path, maximum=MAX_SECRET) -> bytes:
    # O_NOFOLLOW closes the final-component symlink race. Intermediate paths
    # were resolved by the caller before opening a regular user-readable file.
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise EngineError("Некорректный или слишком большой файл профиля")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            data = handle.read(maximum + 1)
        if len(data) > maximum:
            raise EngineError("Файл профиля превышает допустимый размер")
        return data
    finally:
        if fd >= 0:
            os.close(fd)


def _quote(value: str) -> str:
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def normalize_profile(raw: bytes, read_reference) -> tuple[bytes, dict[str, bytes], dict]:
    """Allowlist directives and copy credentials into an isolated snapshot.

    read_reference is always run as the ordinary user. No credential contents
    or raw source lines are returned in public metadata/error messages.
    """
    if len(raw) > MAX_PROFILE:
        raise EngineError("Рабочая конфигурация слишком большая")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise EngineError("Рабочая конфигурация должна быть UTF-8") from None
    output, files, remotes, routes, dns, domains = [], {}, [], [], [], []
    inline = None
    found_auth = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if inline:
            if line.lower() == f"</{inline}>":
                output.append(line)
                inline = None
            else:
                # Embedded PEM data stays only in the private normalized file.
                if line.startswith("<"):
                    raise EngineError("Вложенные секции профиля не поддерживаются")
                output.append(raw_line)
            continue
        if not line or line.startswith(("#", ";")):
            continue
        marker = re.fullmatch(r"<([A-Za-z0-9_-]+)>", line)
        if marker:
            inline = marker.group(1).lower()
            if inline not in INLINE_OPTIONS:
                raise EngineError("Профиль содержит неподдерживаемую встроенную секцию")
            output.append(f"<{inline}>")
            continue
        try:
            words = shlex.split(line, comments=True, posix=True)
        except ValueError:
            raise EngineError("Ошибка синтаксиса рабочего профиля") from None
        if not words:
            continue
        option = words[0].removeprefix("--").lower()
        values = words[1:]
        if option not in SAFE_OPTIONS or any("\x00" in item or "\n" in item or "\r" in item for item in values):
            raise EngineError("Профиль содержит неподдерживаемую или исполняемую директиву")
        if option == "auth-user-pass":
            # Never read an auth file or accept a stored password; UI supplies OTP.
            found_auth = True
            continue
        if option == "auth-nocache":
            continue
        if option == "dev" and (not values or values[0] != "tun"):
            raise EngineError("Поддерживается только рабочий профиль dev tun")
        if option == "dev-type" and values != ["tun"]:
            raise EngineError("Поддерживается только интерфейс tun")
        if option == "proto" and (not values or values[0] not in {"udp", "udp4", "udp6", "tcp-client", "tcp4-client", "tcp6-client", "tcp"}):
            raise EngineError("Неподдерживаемый транспорт OpenVPN")
        if option in FILE_OPTIONS:
            if not values or len(values) > (2 if option == "tls-auth" else 1):
                raise EngineError("Некорректная ссылка на сертификат или ключ")
            data = read_reference(values[0])
            if not data or len(data) > MAX_SECRET:
                raise EngineError("Сертификат или ключ отсутствует либо слишком большой")
            name = f"credential-{len(files)}.bin"
            files[name] = data
            values = [name] + values[1:]
        if option == "remote":
            if not 1 <= len(values) <= 3 or len(values[0]) > 253 or not re.fullmatch(r"[A-Za-z0-9_.:%-]+", values[0]):
                raise EngineError("Некорректный адрес рабочего VPN")
            if len(values) >= 2 and (not values[1].isdigit() or not 1 <= int(values[1]) <= 65535):
                raise EngineError("Некорректный порт рабочего VPN")
            remotes.append(values[0])
        if option == "route" and values:
            try:
                network = ipaddress.ip_network(values[0] + ("/" + values[1] if len(values) >= 2 else "/32"), strict=False)
                if network.prefixlen == 0:
                    raise ValueError()
                routes.append(str(network))
            except ValueError:
                raise EngineError("Рабочий профиль содержит некорректный или глобальный маршрут") from None
        if option == "route-ipv6" and values:
            try:
                network = ipaddress.ip_network(values[0], strict=False)
                if network.version != 6 or network.prefixlen == 0:
                    raise ValueError()
                routes.append(str(network))
            except ValueError:
                raise EngineError("Рабочий профиль содержит некорректный IPv6-маршрут") from None
        if option == "dhcp-option" and len(values) == 2:
            if values[0] in {"DNS", "DNS6"}:
                try:
                    dns.append(str(ipaddress.ip_address(values[1])))
                except ValueError:
                    raise EngineError("Некорректный DNS рабочего профиля") from None
            elif values[0] in {"DOMAIN", "DOMAIN-SEARCH"}:
                if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", values[1]):
                    raise EngineError("Некорректный DNS-домен рабочего профиля")
                domains.append(values[1].lower().rstrip("."))
        output.append(" ".join([option] + [_quote(value) for value in values]))
    if inline:
        raise EngineError("Незакрытая встроенная секция рабочего профиля")
    if not remotes:
        raise EngineError("В рабочем профиле отсутствуют серверы")
    output += ["auth-user-pass", "auth-nocache"]
    metadata = {"remote_hosts": list(dict.fromkeys(remotes)), "route_cidrs": routes,
                "dns_servers": list(dict.fromkeys(dns)), "dns_domains": list(dict.fromkeys(domains)),
                "auth_requested": found_auth}
    return ("\n".join(output) + "\n").encode(), files, metadata


def import_work_profile(settings: dict, destination: Path) -> dict:
    """Called on explicit work Start only; never from periodic metadata scans."""
    folder = Path(settings.get("folder", "")).expanduser().resolve()
    selected = settings.get("selected_file")
    if not selected or not _safe_name(selected):
        raise EngineError("Сначала выбери рабочую конфигурацию")
    path = (folder / selected).resolve()
    if not _inside(path, folder):
        raise EngineError("Конфигурация должна находиться в выбранной папке")
    try:
        if path.suffix.lower() == ".zip":
            with zipfile.ZipFile(path) as archive:
                members = archive.infolist()
                if len(members) > 500 or sum(item.file_size for item in members) > MAX_PACKAGE:
                    raise EngineError("Архив рабочего VPN слишком большой")
                names = {}
                for item in members:
                    if not _safe_name(item.filename) or stat.S_ISLNK(item.external_attr >> 16):
                        raise EngineError("Архив содержит небезопасный путь")
                    if not item.is_dir():
                        if item.filename in names:
                            raise EngineError("Архив содержит повторяющиеся файлы")
                        names[item.filename] = item
                profiles = [name for name in names if name.lower().endswith((".ovpn", ".conf")) and not name.startswith("__MACOSX/")]
                if len(profiles) != 1:
                    raise EngineError("В архиве должен быть один профиль OpenVPN")
                config_name = profiles[0]
                if names[config_name].file_size > MAX_PROFILE:
                    raise EngineError("Рабочая конфигурация слишком большая")
                parent = PurePosixPath(config_name).parent
                def read_ref(name):
                    if not _safe_name(name):
                        raise EngineError("Ссылки на сертификаты должны оставаться внутри архива")
                    member = str(parent / name)
                    if member not in names or names[member].file_size > MAX_SECRET:
                        raise EngineError("Сертификат или ключ не найден в архиве")
                    return archive.read(names[member])
                normalized, files, metadata = normalize_profile(archive.read(names[config_name]), read_ref)
        else:
            raise EngineError("Нужен архив ZIP")
    except EngineError:
        raise
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
        raise EngineError("Не удалось безопасно прочитать рабочий профиль и сертификаты") from None
    destination.mkdir(parents=True, mode=0o700)
    os.chmod(destination, 0o700)
    private_write(destination / "profile.ovpn", normalized)
    for name, data in files.items():
        private_write(destination / name, data)
    metadata["revision"] = hashlib.sha256(normalized + b"".join(files.values())).hexdigest()
    private_write(destination / "manifest.json", json.dumps(metadata).encode())
    return {"config_path": str(destination / "profile.ovpn"), "revision": metadata["revision"],
            "remote_count": len(metadata["remote_hosts"]), "credential_count": len(files)}


