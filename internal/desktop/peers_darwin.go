package desktop

import (
	"context"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// The kernel control unit is one greater than the utun suffix. Only report
// owners of broad, unscoped tunnel routes, never idle system utuns.
// Process names are for display only. They are never used for routing.
var controlOwner = regexp.MustCompile(`^([[:alnum:]_.-]{1,64}):([1-9][0-9]{0,9})$`)
var appName = regexp.MustCompile(`^[\pL\pN ._()+-]{1,64}$`)
var legacyEngine = regexp.MustCompile(`^/(private/)?var/run/h_vpn-[0-9]+-session-[[:alnum:]_-]+/(xray|openvpn)$`)
var connectedService = regexp.MustCompile(`(?m)^\s*\*?\s*\(Connected\)\s+([0-9A-Fa-f-]{36})\s+[^\n"]*"([^"\n]+)"`)

// Network Extensions may use a shared Apple helper. Only attribute a
// service to a tunnel when the status explicitly names that interface.
func serviceNames(ctx context.Context, run runner) map[string]string {
	names := map[string]string{}
	list, err := run(ctx, "/usr/sbin/scutil", "--nc", "list")
	if err != nil {
		return names
	}
	for _, match := range connectedService.FindAllStringSubmatch(list, 16) {
		if !appName.MatchString(match[2]) {
			continue
		}
		text, err := run(ctx, "/usr/sbin/scutil", "--nc", "status", match[1])
		if err != nil {
			continue
		}
		for _, line := range strings.Split(text, "\n") {
			key, iface, ok := strings.Cut(line, ":")
			iface = strings.TrimSpace(iface)
			if ok && strings.TrimSpace(key) == "InterfaceName" && tunnelName.MatchString(iface) {
				names[iface] = match[2]
			}
		}
	}
	return names
}

func vpnOwners(ctx context.Context, run runner, peers []string) string {
	if len(peers) == 0 {
		return ""
	}
	result := append([]string(nil), peers...)
	out, _ := run(ctx, "/usr/sbin/netstat", "-anv", "-f", "system")
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 11 || fields[0] != "kctl" || fields[len(fields)-1] != "com.apple.net.utun_control" {
			continue
		}
		unit, e := strconv.Atoi(fields[len(fields)-3])
		if e != nil || unit < 1 {
			continue
		}
		owner := controlOwner.FindStringSubmatch(fields[7])
		if owner == nil {
			continue
		}
		for i, peer := range peers {
			if peer != "utun"+strconv.Itoa(unit-1) {
				continue
			}
			label := owner[1]
			if path, e := run(ctx, "/bin/ps", "-p", owner[2], "-o", "comm="); e == nil {
				if root, _, found := strings.Cut(strings.TrimSpace(path), ".app/"); found && appName.MatchString(filepath.Base(root)) {
					label = filepath.Base(root)
				} else if legacyEngine.MatchString(strings.TrimSpace(path)) || strings.Contains(path, "/ru.hvpn.network.") {
					label = "Hvpn · прежняя версия"
				}
			}
			switch label {
			case "xray":
				label = "Xray"
			case "openvpn":
				label = "OpenVPN"
			case "nehelper", "kernel_task", "nesessionmanager":
				continue
			}
			result[i] = label + " (" + peer + ")"
		}
	}
	var names map[string]string
	for i, peer := range peers {
		if result[i] != peer {
			continue
		}
		if names == nil {
			names = serviceNames(ctx, run)
		}
		if name := names[peer]; name != "" {
			result[i] = name + " (" + peer + ")"
		}
	}
	return strings.Join(result, ", ")
}

// Keep diagnostic subprocesses off the command queue and out of the root
// broker. A failed lookup must never veto a connection.
func (b *board) watchVPNs() {
	timer := time.NewTicker(5 * time.Second)
	defer timer.Stop()
	for {
		b.a.mu.Lock()
		own := ""
		if b.a.tun != nil {
			own = b.a.tun.name
		}
		b.a.mu.Unlock()
		if routes, err := readRoutes(); err == nil {
			ctx, cancel := context.WithTimeout(b.ctx, 3*time.Second)
			notice := vpnOwners(ctx, command, routes.peers(own))
			cancel()
			b.a.mu.Lock()
			b.a.otherVPN = notice
			b.a.mu.Unlock()
		}
		select {
		case <-timer.C:
		case <-b.ctx.Done():
			return
		}
	}
}
