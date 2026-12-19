"""Run installer logic against a temporary tree, simulated launchd and clock.

The test shell has no system binaries on PATH, no administrative privileges,
and never touches a system job, /Applications or /Library.
"""
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest

INSTALLER = Path(__file__).resolve().parents[1] / "Installer"
LABEL = "ru.hvpn.desktop"
MOCK = r"""
PATH=/nonexistent
export PATH
tick=0
export tick
sleep() { tick=$((tick + $1)); }
uname() { echo arm64; }
sw_vers() { echo 15; }
cut() { /usr/bin/cut "$@"; }
stat() {
    case "$3" in
        /dev/console) echo 501 ;;
        */api.sock|*/openvpn.sock) echo "501:600" ;;
        */ru.hvpn.desktop) if [ "$1" = -f ] && [ "$3" = "db/ru.hvpn.desktop" ]; then echo "0:700"; else echo 0; fi ;;
        *) echo 0 ;;
    esac
}
cat() { echo 501; }
chown() { :; }
chmod() { :; }
mktemp() { echo db/ru.hvpn.desktop/new; }
mv() { echo "replaced $tick"; }
plutil() { :; }
pgrep() { [ "$tick" -lt "$process_until" ]; }
launchctl() {
    case "$1" in
        print)
            case "$2" in
                system/ru.hvpn.desktop) [ "$tick" -lt "$label_until" ] || [ "$tick" -ge "$registered" ] ;;
                gui/501/ru.hvpn.daemon.501|system/ru.hvpn.network.501) [ "$legacy" = 1 ] ;;
                *) return 1 ;;
            esac ;;
        disable) echo "disable $2 $tick" ;;
        bootout) echo "bootout $tick"; return "$bootout_code" ;;
        bootstrap)
            echo "bootstrap $tick"
            if [ "$tick" -lt "$blocked_until" ]; then return "$bootstrap_code"; fi
            registered=$tick ;;
        *) exit 99 ;;
    esac
}
"""


class InstallerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        for directory in ("db", "run", "Library/PrivilegedHelperTools"):
            (self.root / directory / LABEL).mkdir(parents=True)
        (self.root / "db" / LABEL / "owner").write_text("501\n")
        plist = self.root / "Library/LaunchDaemons" / (LABEL + ".plist")
        plist.parent.mkdir()
        plist.touch()
        service = self.root / "Library/PrivilegedHelperTools" / LABEL
        for item in ("openvpn", "xray", "management.pyz"):
            (service / item).touch()
        checker = service / "hvpn-service"
        checker.write_text('#!/bin/sh\n[ "$1" = check-service ] || exit 99\necho "query $tick"\n[ "$tick" -ge "$ready_at" ]\n')
        checker.chmod(0o700)

    def simulate(self, name, success=True, **overrides):
        script = (INSTALLER / name).read_text()
        script = script.replace("PATH=/usr/bin:/bin:/usr/sbin:/sbin", MOCK)
        self.assertIn("PATH=/nonexistent", script)
        for system, local in (("/Library/", "Library/"), ("/Applications/", "Applications/"),
                              ("/var/db/", "db/"), ("/var/run/", "run/")):
            script = script.replace(system, local)
        options = dict(legacy=0, label_until=0, process_until=0, registered=999,
                       blocked_until=0, ready_at=0, bootstrap_code=5, bootout_code=0)
        options.update(overrides)
        result = subprocess.run(["/bin/sh", "-c", script, name, "pkg", "/", "/"],
                                cwd=self.root, env={k: str(v) for k,v in options.items()},
                                text=True, capture_output=True, timeout=5)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        return result.stdout.splitlines()

    def sockets(self):
        for name in ("api.sock", "openvpn.sock"):
            with socket.socket(socket.AF_UNIX) as s:
                s.bind(str(self.root / "run" / LABEL / name))

    def test_wait_for_removal(self):
        self.assertEqual(self.simulate("preinstall", label_until=31, process_until=29),
                         ["bootout 0", "replaced 31"])
        self.assertEqual(self.simulate("preinstall", process_until=9), ["replaced 9"])
        self.assertEqual(self.simulate("preinstall", label_until=5, bootout_code=5),
                         ["bootout 0", "replaced 5"])
        self.assertEqual(self.simulate("preinstall"), ["replaced 0"])

    def test_abort_before_overwriting_a_busy_service(self):
        self.assertEqual(self.simulate("preinstall", False, label_until=90), ["bootout 0"])

    def test_registration_race_and_delayed_worker(self):
        self.sockets()
        events = self.simulate("postinstall", blocked_until=3, ready_at=5)
        self.assertEqual(events, ["bootstrap 0","bootstrap 1","bootstrap 2","bootstrap 3",
                                  "query 3","query 4","query 5"])

    def test_legacy_jobs_only_disabled_after_success(self):
        self.sockets()
        events = self.simulate("postinstall", legacy=1, ready_at=1)
        self.assertEqual(events, ["bootstrap 0", "query 0", "query 1",
                                  "disable gui/501/ru.hvpn.daemon.501 1",
                                  "disable system/ru.hvpn.network.501 1"])
        failed = self.simulate("postinstall", False, legacy=1, ready_at=999)
        self.assertFalse(any(line.startswith("disable") for line in failed))

    def test_do_not_accept_stale_sockets(self):
        self.sockets()
        events = self.simulate("postinstall", False, ready_at=999)
        self.assertEqual(events[-1], "query 19")

    def test_bootstrap_failures_are_bounded(self):
        self.assertEqual(self.simulate("postinstall", False, blocked_until=90, bootstrap_code=77),
                         ["bootstrap 0"])
        self.assertEqual(self.simulate("postinstall", False, blocked_until=90)[-1],
                         "bootstrap 40")


if __name__ == "__main__":
    unittest.main()
