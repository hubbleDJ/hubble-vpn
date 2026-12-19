package desktop

import (
	"context"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"hvpn/internal/packet"
)

// A DNS-only service has no corresponding IPv4/IPv6 service. configd strips
// SearchOrder from it, but preserves a numeric order per supplemental domain.
// The empty match domain selects the default, leaving split DNS intact.
const dnsDictionary = `d.init
d.add ServerAddresses * ` + packet.DNS + `
d.add ServerPort # 53
d.add SupplementalMatchDomains * ""
d.add SupplementalMatchOrders * # 1
d.add SupplementalMatchDomainsNoSearch # 1
`

// A temporary Dynamic Store record is tied to the lifetime of scutil's
// connection. The stdin pipe closes even on abrupt supervisor termination.
func temporaryDNS(ctx context.Context) (func(), error) {
	cmd := exec.Command("/usr/sbin/scutil")
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	input, e := cmd.StdinPipe()
	if e != nil {
		return nil, errDNSSetup
	}
	if cmd.Start() != nil {
		_ = input.Close()
		return nil, errDNSSetup
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	closeDNS := func() {
		_ = input.Close()
		select {
		case <-done:
		case <-time.After(time.Second):
			_ = cmd.Process.Kill()
			<-done
		}
	}
	if _, err := io.WriteString(input, dnsDictionary+"add "+dnsKey+" temporary\n"); err != nil {
		closeDNS()
		return nil, errDNSSetup
	}
	if err := waitForDNS(ctx, command, done); err != nil {
		closeDNS()
		return nil, err
	}
	return closeDNS, nil
}

func waitForDNS(ctx context.Context, run runner, done <-chan struct{}) error {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	poll := time.NewTicker(100 * time.Millisecond)
	defer poll.Stop()
	last := errDNSSetup
	for {
		select {
		case <-ctx.Done():
			return last
		case <-done:
			return errDNSSetup
		case <-poll.C:
			err := checkDNS(ctx, run)
			if ctx.Err() != nil {
				return last
			}
			if err == nil {
				return nil
			}
			last = err
		}
	}
}

type resolver struct {
	servers []string
	iface   string
	scoped  bool
	order   int
	port    int
}

func (r resolver) isTUN() bool {
	return r.port == 53 && len(r.servers) == 1 && r.servers[0] == packet.DNS
}

// scutil prints several independent lists, each numbering resolvers from 1.
// Keep scoped entries for physical upstream discovery, but never let them
// (or a split domain or a service-specific resolver) win the global check.
func defaultResolvers(text string) []resolver {
	var result []resolver
	var r resolver
	var scoped, service, active bool
	finish := func() {
		if active && len(r.servers) != 0 {
			result = append(result, r)
		}
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "DNS configuration"):
			finish()
			active = false
			scoped = strings.Contains(line, "scoped queries")
			service = line != "DNS configuration" && !scoped
		case strings.HasPrefix(line, "resolver #"):
			finish()
			r = resolver{scoped: scoped, port: 53, order: 200000}
			active = !service
		case active:
			key, value, ok := strings.Cut(line, ":")
			if !ok {
				continue
			}
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			switch {
			case key == "domain":
				active = value == "" || value == "."
			case key == "flags":
				r.scoped = r.scoped || strings.Contains(value, "Scoped")
				if strings.Contains(value, "Service-specific") {
					active = false
				}
			case key == "if_index":
				r.iface = "unknown"
				if _, v, ok := strings.Cut(value, "("); ok {
					r.iface, _, _ = strings.Cut(v, ")")
				}
			case key == "order":
				if n, err := strconv.Atoi(value); err == nil {
					r.order = n
				}
			case key == "port":
				r.port, _ = strconv.Atoi(value)
			case strings.HasPrefix(key, "nameserver["):
				if key == "nameserver[0]" || len(r.servers) > 0 {
					r.servers = append(r.servers, value)
				}
			}
		}
	}
	finish()
	return result
}

func scopedDNS(text, name string, allowDefault bool) []string {
	var fallback []string
	for _, r := range defaultResolvers(text) {
		servers := dnsAddresses(strings.Join(r.servers, " "))
		if len(servers) == 0 {
			continue
		}
		if r.iface == name {
			return servers
		}
		if allowDefault && !r.scoped && r.iface == "" && len(fallback) == 0 {
			fallback = servers
		}
	}
	return fallback
}

func checkDNS(ctx context.Context, run runner) error {
	out, err := run(ctx, "/usr/sbin/scutil", "--dns")
	if err != nil {
		return errDNSRead
	}
	// A lower order wins. For equal orders keep the system's resolver order.
	var first *resolver
	registered := false
	for _, r := range defaultResolvers(out) {
		if r.scoped {
			continue
		}
		if first == nil || r.order < first.order {
			first = &r
		}
		registered = registered || r.isTUN()
	}
	if !registered {
		return errDNSSetup
	}
	if !first.isTUN() {
		return errDNSPriority
	}
	return nil
}
