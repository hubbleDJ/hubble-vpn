package custom

import (
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	ac "github.com/amnezia-vpn/amneziawg-go/conn"
	ad "github.com/amnezia-vpn/amneziawg-go/device"
	at "github.com/amnezia-vpn/amneziawg-go/tun"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun"
	"hvpn/core"
)

type wgDevice interface {
	IpcSet(string) error
	IpcGetOperation(io.Writer) error
	Up() error
	Wait() chan struct{}
	Close()
}

// The fork uses distinct Event and Endpoint types. Both devices use the
// existing Hubble netstack and a single already bound outer socket.
type awgTun struct {
	tun.Device
	events chan at.Event
}

func (t awgTun) Events() <-chan at.Event { return t.events }
func awgTunnel(t tun.Device) awgTun {
	a := awgTun{t, make(chan at.Event, 4)}
	go func() {
		defer close(a.events)
		for e := range t.Events() {
			a.events <- at.Event(e)
		}
	}()
	return a
}

type awgBind struct{ *peerBind }

func (b awgBind) Open(port uint16) ([]ac.ReceiveFunc, uint16, error) {
	fs, n, err := b.peerBind.Open(port)
	if err != nil {
		return nil, 0, err
	}
	return []ac.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []ac.Endpoint) (int, error) {
		var orig [1]conn.Endpoint
		n, err := fs[0](bufs, sizes, orig[:])
		if n == 1 {
			eps[0] = orig[0]
		}
		return n, err
	}}, n, nil
}
func (b awgBind) Send(bufs [][]byte, _ ac.Endpoint) error     { return b.peerBind.Send(bufs, nil) }
func (b awgBind) ParseEndpoint(s string) (ac.Endpoint, error) { return b.peerBind.ParseEndpoint(s) }
func awgClient(t tun.Device, b *peerBind) wgDevice {
	return ad.NewDevice(awgTunnel(t), awgBind{b}, ad.NewLogger(ad.LogLevelSilent, ""))
}

var awgField = regexp.MustCompile("^(jc|jmin|jmax|s[1-4]|h[1-4]|i[1-5]|header_protection_key)$")

func AWGField(k string) bool { return awgField.MatchString(strings.ToLower(k)) }
func (p Profile) AWGConfig() (string, string, error) {
	if len(p.AWG) == 0 {
		return "", "wireguard", nil
	}
	version := "awg1"
	var settings strings.Builder
	for _, k := range slices.Sorted(maps.Keys(p.AWG)) {
		v := p.AWG[k]
		if !AWGField(k) || strings.ToLower(k) != k || v == "" || len(v) > 1024 || strings.ContainsAny(v, "\r\n\x00") {
			return "", "", core.ErrConfig
		}
		switch k[0] {
		case 'j', 's':
			n, err := strconv.ParseUint(v, 10, 16)
			if err != nil || n > 1400 || k == "jc" && n > 128 {
				return "", "", core.ErrConfig
			}
			if k == "s3" || k == "s4" {
				version = "awg2"
			}
		case 'h':
			if k == "header_protection_key" {
				return "", "", core.ErrProtocol
			}
			a, b, pair := strings.Cut(v, "-")
			left, err := strconv.ParseUint(a, 10, 32)
			if err != nil || left == 0 {
				return "", "", core.ErrConfig
			}
			if pair {
				right, err := strconv.ParseUint(b, 10, 32)
				if err != nil || left > right {
					return "", "", core.ErrConfig
				}
				version = "awg2"
			}
		case 'i':
			if version == "awg1" {
				version = "awg15"
			}
			// Restrict imported special packets to bounded literal byte sequences.
			if !regexp.MustCompile("^<b 0x([a-fA-F0-9]{2})+>$").MatchString(v) {
				return "", "", core.ErrConfig
			}
		}
		fmt.Fprintf(&settings, "%s=%s\n", k, v)
	}
	for _, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"} {
		if p.AWG[k] == "" {
			return "", "", core.ErrConfig
		}
	}
	lo, _ := strconv.Atoi(p.AWG["jmin"])
	hi, _ := strconv.Atoi(p.AWG["jmax"])
	if hi < lo {
		return "", "", core.ErrConfig
	}
	return settings.String(), version, nil
}
