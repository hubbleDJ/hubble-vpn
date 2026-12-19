// Package sitecheck runs checks on a caller-supplied, session-pinned connection.
package sitecheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/json"
	"errors"
	"hvpn/release"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

//go:embed services.json
var defaults []byte

const source = "https://raw.githubusercontent.com/hubbleDJ/hubble-vpn/main/internal/sitecheck/services.signed.json"
const cache = "services.signed.json"

type Service struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	URL     string   `json:"url"`
	Domains []string `json:"domains"`
	API     string   `json:"api,omitempty"`
	Image   bool     `json:"image,omitempty"`
	Video   string   `json:"video,omitempty"`
}
type Catalog struct {
	Revision int       `json:"revision"`
	Services []Service `json:"services"`
}

var current atomic.Pointer[Catalog]
var writeMu sync.Mutex
var invalid = errors.New("invalid service catalog")
var domainPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*\.[a-z]{2,24}$`)
var idPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func init() {
	c, err := parse(defaults)
	if err != nil {
		panic(err)
	}
	current.Store(c)
}
func Current() *Catalog { return current.Load() }
func (c *Catalog) Find(id string) (Service, bool) {
	for _, s := range c.Services {
		if s.ID == id {
			return s, true
		}
	}
	return Service{}, false
}
func (s Service) Allows(host string) bool {
	h := strings.ToLower(host)
	for _, domain := range s.Domains {
		if h == domain || strings.HasSuffix(h, "."+domain) {
			return true
		}
	}
	return false
}
func (s Service) validURL(u *url.URL) bool {
	return u != nil && u.Scheme == "https" && u.User == nil && u.Port() == "" && len(u.String()) <= 8192 && s.Allows(u.Hostname())
}
func parse(raw []byte) (*Catalog, error) {
	var c Catalog
	if len(raw) > 32768 || json.Unmarshal(raw, &c) != nil || c.Revision < 1 || len(c.Services) < 1 || len(c.Services) > 40 {
		return nil, invalid
	}
	seen := map[string]bool{}
	for _, s := range c.Services {
		if !idPattern.MatchString(s.ID) || seen[s.ID] || len(s.Name) == 0 || len(s.Name) > 64 || s.URL == "" || len(s.Domains) == 0 || len(s.Domains) > 16 {
			return nil, invalid
		}
		seen[s.ID] = true
		for _, d := range s.Domains {
			if !domainPattern.MatchString(d) || len(d) > 253 || strings.Contains(d, "..") || strings.HasSuffix(d, ".local") {
				return nil, invalid
			}
		}
		for _, v := range []string{s.URL, s.API, s.Video} {
			if v != "" {
				u, err := url.Parse(v)
				if err != nil || !s.validURL(u) {
					return nil, invalid
				}
			}
		}
		if strings.ContainsAny(s.URL, "?#|") {
			return nil, invalid
		}
	}
	return &c, nil
}
func verify(raw, key []byte) (*Catalog, error) {
	var env struct{ Payload, Signature []byte }
	if len(raw) > 65536 || json.Unmarshal(raw, &env) != nil {
		return nil, invalid
	}
	k, err := x509.ParsePKIXPublicKey(key)
	pub, ok := k.(*ecdsa.PublicKey)
	hash := sha256.Sum256(append([]byte("hubble-services-v1\n"), env.Payload...))
	if err != nil || !ok || !ecdsa.VerifyASN1(pub, hash[:], env.Signature) {
		return nil, invalid
	}
	return parse(env.Payload)
}
func Load(dir string) {
	writeMu.Lock()
	defer writeMu.Unlock()
	f, err := os.Open(filepath.Join(dir, cache))
	if err != nil {
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 65537))
	if err != nil {
		return
	}
	if c, err := verify(raw, release.PublicKey()); err == nil && c.Revision > Current().Revision {
		current.Store(c)
	}
}

// Update requests only a fixed public file, never profile or diagnostic data.
func Update(ctx context.Context, dir string, dial Dial) error {
	t := &http.Transport{DialContext: dial, DisableKeepAlives: true, MaxResponseHeaderBytes: 32768}
	h := http.Client{Transport: t, Timeout: 12 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequestWithContext(ctx, "GET", source, nil)
	r, err := h.Do(req)
	if err != nil {
		return invalid
	}
	defer r.Body.Close()
	if r.StatusCode != 200 {
		return invalid
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 65537))
	if err != nil {
		return invalid
	}
	c, err := verify(raw, release.PublicKey())
	if err != nil {
		return err
	}
	writeMu.Lock()
	defer writeMu.Unlock()
	old := Current()
	if c.Revision < old.Revision {
		return invalid
	}
	if c.Revision == old.Revision {
		return nil
	}
	for _, s := range old.Services {
		if _, ok := c.Find(s.ID); !ok {
			return invalid
		}
	}
	f, err := os.CreateTemp(dir, ".checks-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return invalid
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, cache)); err != nil {
		return err
	}
	current.Store(c)
	return nil
}

type Dial func(context.Context, string, string) (net.Conn, error)

const (
	Required   = "required"
	Preferred  = "preferred"
	Diagnostic = "diagnostic"
)

type Spec struct{ ID, URL, Mode, Service string }

func (s Spec) Policy() string {
	if s.Mode == "" {
		return Required
	}
	return s.Mode
}
func (s Spec) Valid() bool {
	u, err := url.Parse(s.URL)
	return (s.Policy() == Required || s.Mode == Preferred || s.Mode == Diagnostic) && (s.Service == "" || idPattern.MatchString(s.Service)) && err == nil && len(s.URL) <= 2048 && !strings.ContainsAny(s.URL, "?#\\ \r\n\t") && u.User == nil && u.Hostname() != "" && (u.Scheme == "https" || u.Scheme == "http")
}

// Android persists string lists. Keep old plain URLs readable. Export uses explicit fields.
func (s Spec) Encode() string {
	if s.Policy() == Required && s.Service == "" {
		return s.URL
	}
	return s.Policy() + "|" + s.Service + "|" + s.URL
}
func Decode(v string) Spec {
	a, b, ok := strings.Cut(v, "|")
	if ok && !strings.HasPrefix(a, "https://") && !strings.HasPrefix(a, "http://") {
		if id, u, ok := strings.Cut(b, "|"); ok {
			return Spec{Mode: a, Service: id, URL: u}
		}
	}
	return Spec{URL: v}
}
func (s Spec) Resolve() (Service, bool) {
	if s.Service == "" {
		return Service{URL: s.URL}, true
	}
	return Current().Find(s.Service)
}
