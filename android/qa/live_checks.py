"""Check the two disposable profiles described in README on a dedicated phone AVD."""
import argparse
import subprocess
import time
from pathlib import Path

import device_checks as ui


def expect(host, value, udp=False):
    kind = "-u" if udp else ""
    # Android nc can return success after a local TCP handshake even when
    # routing later refuses the stream. Only the peer response proves egress.
    reply = subprocess.run(
        ["adb", "-s", ui.serial, "shell", f"echo hi | timeout 4 nc {kind} -w 2 {host} 18765"],
        capture_output=True, timeout=10,
    )
    if reply.stdout.strip() != value.encode() or (not value and reply.stderr):
        raise AssertionError((host, kind, "unexpected response or adb error"))


def exercise(name, marker):
    ui.tap("Подключить " + name)
    for _ in range(15):
        if any(n.get("content-desc") == "Отключить " + name for n in ui.tree().iter("node")):
            break
        time.sleep(.5)
    ui.find("Отключить " + name)
    expect("10.0.2.2", marker)
    expect("10.0.2.2", marker, udp=True)
    if name == "Lab":
        expect("peer.test", marker)
        expect("peer.test", marker, udp=True)
    ui.tap("Раскрыть профиль " + name)
    time.sleep(1.8)
    ui.snap("verified-" + name)
    ui.tap("Остановить")
    time.sleep(1)
    ui.find("Маршрутизация выключена")
    expect("10.0.2.2", "direct")
    print(name, "OK")


def main():
    if ui.adb("emu", "avd", "name").decode().splitlines()[0] != "HvpnLab":
        raise SystemExit("Requires the isolated HvpnLab AVD")
    ui.out = Path("build/liveqa")
    ui.out.mkdir(parents=True, exist_ok=True)
    ui.shell("am", "start", "-W", "-n", "dev.hvpn/dev.hvpn.MainActivity")
    ui.find("Маршрутизация выключена")
    ui.find("Подключить Lab")
    options = argparse.ArgumentParser()
    options.add_argument("--mixed", action="store_true", help="Use Mixed with the VLESS-only policy instead of Xray")
    name = "Mixed" if options.parse_args().mixed else "Xray"
    ui.find("Подключить " + name)
    expect("10.0.2.2", "direct")
    exercise("Lab", "tunnel")
    exercise(name, "vless")


if __name__ == "__main__":
    main()
