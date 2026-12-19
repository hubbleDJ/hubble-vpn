package desktop

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"hvpn/core"
)

// DNS-only services must supply a numeric array, one order per match domain.
// Never publish a Dynamic Store record from a test.
func TestDNSDictionary(t *testing.T) {
	if !strings.Contains(dnsDictionary, "\nd.add SupplementalMatchDomains * \"\"\n") ||
		!strings.Contains(dnsDictionary, "\nd.add SupplementalMatchOrders * # 1\n") ||
		!strings.Contains(dnsDictionary, "\nd.add ServerAddresses * 198.18.0.2\n") {
		t.Fatal("missing default match domain, numeric order or TUN DNS")
	}
}

// Exercise the real scutil dictionary parser and the host's DNS layout.
// Only d.show is issued after building the process-local dictionary.
func TestReadOnlyDNSPreflight(t *testing.T) {
	if os.Getenv("HVPN_READ_ONLY_PREFLIGHT") != "1" {
		t.Skip("live DNS inspection disabled")
	}
	for _, line := range strings.Split(dnsDictionary, "\n") {
		if line != "" && line != "d.init" && !strings.HasPrefix(line, "d.add ") {
			t.Fatal("not a dictionary-only command")
		}
	}
	cmd := exec.CommandContext(t.Context(), "/usr/sbin/scutil")
	cmd.Stdin = strings.NewReader(dnsDictionary + "d.show\n")
	out, err := cmd.Output()
	if err != nil || !strings.Contains(strings.Join(strings.Fields(string(out)), " "), "SupplementalMatchOrders : <array> { 0 : 1 }") {
		t.Fatal("scutil did not build the supplemental order array")
	}
	text, err := command(t.Context(), "/usr/sbin/scutil", "--dns")
	if err != nil || len(defaultResolvers(text)) == 0 {
		t.Fatal("cannot read active resolvers")
	}
	// Simulate propagation without adding anything to the Dynamic Store.
	run := func(context.Context, string, ...string) (string, error) {
		return desktopDNS + text, nil
	}
	if err = checkDNS(t.Context(), run); err != nil {
		t.Fatal("simulated priority with current DNS", err)
	}
	t.Log("scutil parsed the numeric order array, simulated TUN DNS has priority")
}

const peerDNS = "resolver #1\n nameserver[0] : 127.0.0.1\n flags : Supplemental, Request A records\n order : 101600\n"
const tunResolver = "resolver #2\n nameserver[0] : 198.18.0.2\n flags : Supplemental, Request A records\n"
const desktopDNS = tunResolver + " order : 1\n"
const networkDNS = "resolver #3\n nameserver[0] : 192.0.2.1\n if_index : 14 (en0)\n order : 200000\n"
const beforeFixDNS = peerDNS + tunResolver + " order : 101800\n" + networkDNS

func TestDefaultDNSPriority(t *testing.T) {
	const split = "resolver #4\n search domain[0] : test.invalid\n domain : test.invalid\n nameserver[0] : 192.0.2.33\n order : 0\n"
	const scoped = "DNS configuration (for scoped queries)\n"
	const service = "DNS configuration (for service-specific queries)\n"
	for _, tc := range []struct {
		name, raw string
		want      error
	}{
		{"reported conflict", beforeFixDNS, errDNSPriority},
		{"explicit priority", desktopDNS + peerDNS + networkDNS, nil},
		{"lowest order wins", peerDNS + desktopDNS + networkDNS, nil},
		{"ignore split and scoped", split + desktopDNS + scoped + peerDNS + service + peerDNS, nil},
		{"tie with peer first", strings.Replace(peerDNS, "101600", "1", 1) + desktopDNS, errDNSPriority},
		{"tie with Hvpn first", desktopDNS + strings.Replace(peerDNS, "101600", "1", 1), nil},
		{"not registered", peerDNS + networkDNS, errDNSSetup},
		{"only scoped", peerDNS + scoped + desktopDNS, errDNSSetup},
		{"only service", peerDNS + service + desktopDNS, errDNSSetup},
		{"only split", desktopDNS + " domain : test.invalid\n", errDNSSetup},
		{"secondary address", peerDNS + " nameserver[1] : 198.18.0.2\n", errDNSSetup},
		{"other port", desktopDNS + " port : 5353\n", errDNSSetup},
		{"scoped flag", desktopDNS + " flags : Scoped, Request A records\n", errDNSSetup},
		{"search domain", desktopDNS + " search domain[0] : test.invalid\n", nil},
		{"empty", "", errDNSSetup},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(_ context.Context, exe string, args ...string) (string, error) {
				if exe != "/usr/sbin/scutil" || strings.Join(args, " ") != "--dns" {
					t.Fatal("unexpected system command")
				}
				return "DNS configuration\n" + tc.raw, nil
			}
			if got := checkDNS(t.Context(), run); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
	if got := scopedDNS(split+desktopDNS+peerDNS+scoped+networkDNS, "en0", false); len(got) != 1 || got[0] != "192.0.2.1" {
		t.Fatal("physical DNS discovery used a split or VPN resolver")
	}
}

func TestDNSPropagation(t *testing.T) {
	calls := 0
	run := func(_ context.Context, _ string, _ ...string) (string, error) {
		calls++
		switch calls {
		case 1:
			return "", io.EOF
		case 2:
			return beforeFixDNS, nil
		default:
			return desktopDNS + peerDNS, nil
		}
	}
	if err := waitForDNS(t.Context(), run, nil); err != nil || calls != 3 {
		t.Fatal("did not wait for effective DNS priority", err, calls)
	}
	done := make(chan struct{})
	close(done)
	if err := waitForDNS(t.Context(), run, done); err != errDNSSetup {
		t.Fatal("lost temporary DNS lease", err)
	}
	for _, tc := range []struct {
		raw        string
		fail, want error
	}{
		{beforeFixDNS, nil, errDNSPriority},
		{networkDNS, nil, errDNSSetup},
		{"", io.EOF, errDNSRead},
	} {
		ctx, cancel := context.WithTimeout(t.Context(), 350*time.Millisecond)
		err := waitForDNS(ctx, func(context.Context, string, ...string) (string, error) { return tc.raw, tc.fail }, nil)
		cancel()
		if err != tc.want {
			t.Fatalf("timeout: got %v, want %v", err, tc.want)
		}
	}
}

func TestDNSFailureTransport(t *testing.T) {
	messages := map[string]bool{}
	for _, want := range []error{errDNS, errDNSSetup, errDNSPriority, errDNSRead} {
		a, b := net.Pipe()
		go func() { defer a.Close(); writeFailure(a, want) }()
		err := readReady(b)
		b.Close()
		if err != want {
			t.Fatalf("broker sent %v, want %v", err, want)
		}
		msg := dnsMessage(err)
		if messages[msg] || !strings.Contains(msg, "DNS") {
			t.Fatal("undifferentiated DNS error")
		}
		messages[msg] = true
	}
}

func TestDNSConflictAndRetry(t *testing.T) {
	a := fixture(t)
	a.otherVPN = "Hvpn · прежняя версия (utun99)"
	start := a.startCapture
	a.startCapture = func(*core.Core, string) (*capture, error) { return nil, errDNSPriority }
	for _, action := range []string{"tun-on", "connect"} {
		s := a.handle(request{Version: apiVersion, Action: action, Profile: "imported"})
		if s.TUN != "" || s.Profiles[0].State != "idle" || !strings.Contains(s.Notice, a.otherVPN) ||
			!strings.Contains(s.Problem, "другой DNS") {
			t.Fatal("missing DNS conflict or attempted authentication")
		}
	}
	a.startCapture = start
	s := a.handle(request{Version: apiVersion, Action: "tun-on"})
	if s.TUN == "" || s.Problem != "" || s.Notice != "" {
		t.Fatal("standalone retry failed")
	}
	waitProfiles(t, a, "idle", "idle", "connected")
}

func TestDNSLostAfterStart(t *testing.T) {
	a := fixture(t)
	done := make(chan struct{})
	link := &capture{name: captureName, done: done, stop: func() {}}
	a.startCapture = func(*core.Core, string) (*capture, error) { return link, nil }
	a.handle(request{Version: apiVersion, Action: "tun-on"})
	waitProfiles(t, a, "idle", "idle", "connected")
	link.cause = errDNSPriority
	close(done)
	s := waitProfiles(t, a, "idle", "idle", "idle")
	if !strings.Contains(s.Problem, "другой DNS") || s.TUN != "" {
		t.Fatal("loss of DNS priority not reported")
	}
}
