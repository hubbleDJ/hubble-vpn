// Package nearby implements a foreground, one-archive LAN transfer.
// The two platforms use this same executable protocol over private pipes.
package nearby

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
)

type device struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Pin     string `json:"pin"`
}

var encoding = base64.RawURLEncoding

func validPin(pin string) bool {
	b, e := encoding.DecodeString(pin)
	return e == nil && len(b) == sha256.Size && encoding.EncodeToString(b) == pin
}

func label(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" -_.()", r) {
			b.WriteRune(r)
		}
		if b.Len() >= 56 {
			break
		}
	}
	if name := strings.TrimSpace(b.String()); name != "" {
		return name
	}
	return "HVPN"
}

// Private app storage, separate from the portable configuration.
// Create once without overwriting an existing identity, even on parallel starts.
func identity(dir string) (tls.Certificate, string, error) {
	var zero tls.Certificate
	path := filepath.Join(dir, "identity")
	seed, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		seed = make([]byte, ed25519.SeedSize)
		rand.Read(seed)
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return zero, "", e
		}
		_, err = f.Write(seed)
		if e = f.Close(); err == nil {
			err = e
		}
	}
	if err != nil || len(seed) != ed25519.SeedSize {
		return zero, "", errors.New("identity")
	}
	key := ed25519.NewKeyFromSeed(seed)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return zero, "", err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return zero, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}, fingerprint(cert), nil
}

func fingerprint(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return encoding.EncodeToString(sum[:])
}

func trusted(dir, pin string) (device, bool) {
	var d device
	if !validPin(pin) {
		return d, false
	}
	data, err := os.ReadFile(filepath.Join(dir, "peer-"+pin))
	ok := err == nil && json.Unmarshal(data, &d) == nil && d.Pin == pin
	return d, ok
}

// Separate helper processes handle manual pairing, sync and revocation.
func withPeerLock(dir string, edit func() error) error {
	f, err := os.OpenFile(filepath.Join(dir, ".peer.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	return edit()
}

func refreshAddress(dir, pin string, ip netip.Addr) string {
	if !private(ip) {
		return ""
	}
	var address string
	err := withPeerLock(dir, func() error {
		d, ok := trusted(dir, pin)
		if !ok {
			return mismatch
		}
		old, err := netip.ParseAddrPort(d.Address)
		if err == nil && old.Addr() == ip {
			address = d.Address
			return nil
		}
		// Store the manual receiver port, never the sync or ephemeral source port.
		address = netip.AddrPortFrom(ip, port).String()
		d.Address = address
		return remember(dir, d)
	})
	if err != nil {
		return ""
	}
	return address
}

func remember(dir string, d device) error {
	if !validPin(d.Pin) {
		return errors.New("pin")
	}
	tmp, err := os.CreateTemp(dir, ".peer-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	err = json.NewEncoder(tmp).Encode(d)
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(dir, "peer-"+d.Pin))
}

func list(dir string) ([]device, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	peers := []device{}
	for _, entry := range entries {
		if pin, ok := strings.CutPrefix(entry.Name(), "peer-"); ok {
			if d, ok := trusted(dir, pin); ok {
				peers = append(peers, d)
			}
		}
	}
	return peers, nil
}
