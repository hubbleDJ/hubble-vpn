package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"hvpn/internal/nearby"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"

	"hvpn/catalog"
	"hvpn/core"
	"hvpn/drivers/custom"
	"hvpn/internal/homenet"
	"hvpn/internal/links"
	"hvpn/internal/packet"
	"hvpn/internal/sitecheck"
)

type ruleSet struct {
	ID                 string
	Via, Ignore, Block []string
}
type configuredProfile struct {
	ProtocolPolicy string
	NetworkFilters []homenet.Filter
	ID, Route      string
	Checks         []string
	All            bool
	Sources        []struct {
		Raw, Format string
		Archive     bool
		Enabled     bool
		Servers     []struct {
			ID                string
			Enabled, Filtered bool
			Priority          int
		}
	}
}
type gatewayLogin struct{}

type login struct{ User, Password string }
type settings struct {
	IPMode                                                                          string
	SwitchThresholdMs, ProbeConcurrency, PingIntervalSeconds, SwitchCooldownSeconds int
	DisableIPCheck                                                                  bool
}
type config struct {
	Settings      settings
	Profiles      []configuredProfile
	Sets          []ruleSet
	GeneralRoute  string
	GeneralChecks []string
}
type request struct {
	Review                                bool
	Index                                 *int
	Op, Profile, Host, Raw, Socket, Saved string
	DNS, Nodes                            []string
	Automatic                             map[string]string
	Config                                config
	Login                                 *login
	Format                                string
	File                                  []byte
}
type pushKey struct{}
type selectionResult struct {
	RejectedProfile string         `json:",omitempty"`
	Rejected        []rejectedNode `json:",omitempty"`
	PushNode        string         `json:",omitempty"`
	Pushed          []string       `json:",omitempty"`
}

type response struct {
	RouterCertificate string             `json:",omitempty"`
	Import            *links.Report      `json:",omitempty"`
	Services          *sitecheck.Catalog `json:",omitempty"`
	Ticket            *sitecheck.Ticket  `json:",omitempty"`
	Collected         bool               `json:",omitempty"`
	DirectMS          int64              `json:",omitempty"`
	ExitAt            map[string]int64   `json:",omitempty"`
	Sites             []siteCheck        `json:",omitempty"`
	SitesAt           int64              `json:",omitempty"`
	Observations      []observation      `json:",omitempty"`
	RetryInSeconds    map[string]int     `json:",omitempty"`
	selectionResult
	Starts  map[string]*selectionResult `json:",omitempty"`
	Error   string
	Bundle  string            `json:",omitempty"`
	Results []int64           `json:",omitempty"`
	Exits   map[string]string `json:",omitempty"`
	Running bool
	Servers []descriptor
	Status  []core.Status
	Route   *core.Route
	HTTPS   string `json:",omitempty"`
	Ping    map[string]int64
}
type engine struct {
	browser   sitecheck.Browser
	core      *core.Core
	up        *uplink
	capture   *packet.Stack
	offline   bool
	config    core.Config
	transport *driver
	geo       map[string]core.Set
	input     config
	monitor   *monitor
	progress  func(core.SelectionProgress)
}

// The file is immutable after the app's atomic install. Only the selected
// entry is materialized, and the mapped pages are released after parsing.
func loadSet(path, kind, value string) (core.Set, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, catalog.ErrGeo
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 1 || st.Size() > 192<<20 {
		return nil, catalog.ErrGeo
	}
	raw, err := unix.Mmap(int(f.Fd()), 0, int(st.Size()), unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return nil, catalog.ErrGeo
	}
	defer unix.Munmap(raw)
	return catalog.GeoSet(raw, kind, value)
}

func (e *engine) rules(r ruleSet) ([]core.Rule, error) {
	rules := []core.Rule{}
	for _, group := range []struct {
		action core.Action
		items  []string
	}{{core.Block, r.Block}, {core.Ignore, r.Ignore}, {core.Via, r.Via}} {
		for _, line := range group.items {
			kind, value, ok := strings.Cut(line, ":")
			if !ok {
				return nil, core.ErrConfig
			}
			rule := core.Rule{Action: group.action, Match: core.Match(kind), Value: value}
			switch kind {
			case "geoip", "geosite":
				if !geoPattern.MatchString(line) {
					return nil, catalog.ErrGeo
				}
				if e.geo == nil {
					e.geo = make(map[string]core.Set)
				}
				if e.geo[line] == nil {
					set, err := loadSet(kind+".dat", kind, value)
					if err != nil {
						return nil, catalog.ErrGeo
					}
					e.geo[line] = set
				}
				rule.Match = core.Group
				rule.Value = line
				rule.Set = e.geo[line]
			case "domain", "domain_suffix", "ip_cidr":
			default:
				return nil, core.ErrConfig
			}
			rules = append(rules, rule)
		}
	}
	return rules, nil
}

func (e *engine) apply(input config) error {
	sets := map[string][]core.Rule{}
	for _, r := range input.Sets {
		list, err := e.rules(r)
		if err != nil {
			return err
		}
		sets[r.ID] = list
	}
	if !validChecks(input.GeneralChecks) {
		return core.ErrConfig
	}
	settings := input.Settings
	if settings.SwitchThresholdMs == 0 {
		settings.SwitchThresholdMs = 800
	}
	if settings.ProbeConcurrency == 0 {
		settings.ProbeConcurrency = 4
	}
	if settings.PingIntervalSeconds == 0 {
		settings.PingIntervalSeconds = 120
	}
	if settings.SwitchThresholdMs < 20 || settings.SwitchThresholdMs > 5000 || settings.ProbeConcurrency != 4 && settings.ProbeConcurrency != 8 && settings.ProbeConcurrency != 16 || settings.PingIntervalSeconds < 10 || settings.PingIntervalSeconds > 3600 || settings.SwitchCooldownSeconds < 0 || settings.SwitchCooldownSeconds > 3600 {
		return core.ErrConfig
	}
	input.Settings = settings
	cfg := core.Config{IPMode: settings.IPMode, MaxLatency: time.Duration(settings.SwitchThresholdMs) * time.Millisecond, ParallelProbes: settings.ProbeConcurrency, ProbeTimeout: 6 * time.Second, RankTimeout: 35 * time.Second, OpenTimeout: 35 * time.Second, BlockOnFailure: true}
	if input.GeneralRoute != "" {
		rules, ok := sets[input.GeneralRoute]
		if !ok {
			return core.ErrConfig
		}
		for _, r := range rules {
			if r.Action == core.Block {
				cfg.Block = append(cfg.Block, r)
			}
		}
	}
	d := &driver{mode: cfg.IPMode, nodes: map[string]descriptor{}, direct: e.up, check: "www.gstatic.com:443", tlsConfig: &tls.Config{ServerName: "www.gstatic.com", MinVersion: tls.VersionTLS12}}
	parsed := make(map[[2]string][]descriptor)
	for _, p := range input.Profiles {
		if p.ID == core.General {
			continue
		}
		if !validChecks(p.Checks) || !homenet.ValidFilters(p.NetworkFilters) {
			return core.ErrConfig
		}
		spec := core.Profile{ID: p.ID, ProtocolPolicy: p.ProtocolPolicy}
		if p.Route != "" {
			list, ok := sets[p.Route]
			if !ok {
				return core.ErrConfig
			}
			spec.Rules = list
		}
		var home *custom.Profile
		positions := map[string]int{}
		disabled := map[string]bool{}
		filtered := map[string]bool{}
		for _, s := range p.Sources {
			key := [2]string{s.Format, s.Raw}
			entries, ok := parsed[key]
			if !ok {
				var err error
				entries, err = localSource(s.Format, s.Raw)
				if err != nil {
					return err
				}
				parsed[key] = entries
			}
			if len(s.Servers) != len(entries) {
				return core.ErrConfig
			}
			for i, entry := range entries {
				pref := s.Servers[i]
				if entry.ID != pref.ID {
					return core.ErrConfig
				}
				if (s.Format == "openvpn") != (p.Sources[0].Format == "openvpn") {
					return errors.New("Для OpenVPN нужен отдельный профиль.")
				}
				if pref.Filtered || s.Archive && filtered[entry.ID] {
					if !s.Archive {
						filtered[entry.ID] = true
					}
					continue
				}
				if entry.home != nil {
					home = entry.home
				}
				// A historic copy never changes the current server's enablement or priority.
				if pos, exists := positions[entry.ID]; exists && s.Archive && !spec.Nodes[pos].Archive {
					continue
				}
				// As on desktop, disabling a node wins across subscriptions.
				if !pref.Enabled {
					disabled[entry.ID] = true
				}
				node := core.Node{ID: entry.ID, Family: entry.Family, Transport: entry.Transport, Protocol: entry.Protocol, SharedProbe: entry.vpn == nil && entry.home == nil && !entry.NeedsAuth, Priority: pref.Priority, Archive: s.Archive, Disabled: !s.Enabled || !pref.Enabled}
				if pos, ok := positions[entry.ID]; ok {
					prev := spec.Nodes[pos]
					if !node.Disabled && (prev.Disabled || node.Priority > prev.Priority) {
						spec.Nodes[pos] = node
					}
					continue
				}
				positions[entry.ID] = len(spec.Nodes)
				spec.Nodes = append(spec.Nodes, node)
				d.nodes[entry.ID] = entry
			}
		}
		for id := range disabled {
			spec.Nodes[positions[id]].Disabled = true
		}
		if home != nil && home.Kind != custom.Bypass && p.All && p.Route != "" {
			spec.Rules = append(append([]core.Rule{}, spec.Rules...), core.Rule{Action: core.Via, Match: core.All})
		}
		if home != nil && (len(spec.Nodes) != 1 || len(p.Sources) != 1) {
			return errors.New("Для этого подключения нужен отдельный профиль.")
		}
		if p.Route == "" {
			if home != nil && home.Kind == custom.Bypass {
				return errors.New("Сначала выбери правила для прямого подключения.")
			}
			if home != nil && home.Kind == custom.Home && !fullTunnel(home) {
				for _, prefix := range home.AllowedIPs {
					spec.Rules = append(spec.Rules, core.Rule{Action: core.Via, Match: core.CIDR, Value: prefix.String()})
				}
			} else {
				spec.Rules = []core.Rule{{Action: core.Via, Match: core.All}}
			}
		}
		cfg.Profiles = append(cfg.Profiles, core.ApplyPolicy(spec))
	}
	drivers := map[string]core.Driver{}
	for _, n := range d.nodes {
		drivers[n.Protocol] = d
	}
	if cfg.IPMode != e.config.IPMode {
		if e.capture != nil {
			return errors.New("Перед сменой типа IP останови маршрутизацию.")
		}
		next, err := core.New(cfg, drivers, e.up)
		if err != nil {
			return core.ErrConfig
		}
		e.core.Close()
		e.core = next
	} else if err := e.core.Apply(cfg, drivers); err != nil {
		return core.ErrConfig
	}
	// Status and health checks need profile IDs and URLs only.
	input.Profiles = append([]configuredProfile{}, input.Profiles...)
	for i := range input.Profiles {
		input.Profiles[i].Sources = nil
	}
	input.Sets = nil
	e.input = input
	e.config = cfg
	e.transport = d
	if e.capture != nil {
		e.startMonitor()
	}
	return nil
}
func fullTunnel(d *custom.Profile) bool {
	for _, p := range d.AllowedIPs {
		if p.Bits() == 0 {
			return true
		}
	}
	return false
}

// A library check never installs the source in e.transport or opens a TUN.
func (e *engine) pingSource(ctx context.Context, r request, reply *response) error {
	if e.core == nil || e.transport == nil || r.Format != "" {
		return core.ErrConfig
	}
	items, err := parse(r.Raw)
	if err != nil {
		return err
	}
	d := *e.transport
	d.nodes = make(map[string]descriptor)
	for _, item := range items {
		if item.vpn != nil || item.home != nil {
			return core.ErrConfig
		}
		d.nodes[item.ID] = item
	}
	ids := make(map[string]bool)
	for _, id := range r.Nodes {
		if _, ok := d.nodes[id]; !ok {
			return core.ErrUnknown
		}
		ids[id] = true
	}
	if len(ids) == 0 {
		return core.ErrUnknown
	}
	reply.Ping = make(map[string]int64)
	var mu sync.Mutex
	var wg sync.WaitGroup
	queue := make(chan string)
	for range min(len(ids), e.core.ParallelProbes()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range queue {
				dt, err := e.core.ProbeSource(ctx, core.Node{ID: id, Protocol: d.nodes[id].Protocol, SharedProbe: true}, &d)
				ms := dt.Milliseconds()
				if err != nil {
					ms = -1
				}
				mu.Lock()
				reply.Ping[id] = ms
				mu.Unlock()
			}
		}()
	}
	for id := range ids {
		queue <- id
	}
	close(queue)
	wg.Wait()
	return ctx.Err()
}

func (e *engine) ping(ctx context.Context, r request, reply *response) error {
	reply.Ping = map[string]int64{}
	if r.Profile == core.General {
		dt, err := measure(ctx, e.transport, e.up, e.input.GeneralChecks)
		if err != nil {
			return err
		}
		reply.Ping[core.General] = dt.Milliseconds()
		return nil
	}
	before, _ := e.core.Status(r.Profile)
	var wg sync.WaitGroup
	var mu sync.Mutex
	success := false
	for _, node := range r.Nodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dt, err := e.core.ProbeNode(ctx, r.Profile, node)
			if errors.Is(err, core.ErrUnmeasured) {
				status, _ := e.core.Status(r.Profile)
				if status.State == core.Connected && status.NodeID == node {
					// A second handshake using the same identity would steal the first session.
					dt, err = measure(ctx, e.transport, profileDialer{e.core, r.Profile, status.SessionID}, e.checks(r.Profile))
				} else {
					err = core.ErrOpen
				}
			}
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				reply.Ping[node] = -1
			} else {
				reply.Ping[node] = dt.Milliseconds()
				success = true
			}
		}()
	}
	wg.Wait()
	if r.Review && e.monitor != nil && before.SessionID != 0 && ctx.Err() == nil {
		e.monitor.offerProbes(r.Profile, before.SessionID, reply.Ping)
	}
	if !success {
		return core.ErrAccess
	}
	return nil
}

type profileDialer struct {
	c       *core.Core
	id      string
	session uint64
}

func (p profileDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return p.c.DialProfile(ctx, p.id, p.session, network, address)
}
func (e *engine) execute(r request, out *response) error {
	if r.DNS != nil {
		e.up.update(r.DNS)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
	defer cancel()
	if e.transport != nil && r.Login != nil {
		single := new(atomic.Pointer[login])
		single.Store(r.Login)
		ctx = context.WithValue(ctx, gatewayLogin{}, single)
		e.transport.login = r.Login
		defer func() { e.transport.login = nil }()
	}
	switch r.Op {
	case "router-certificate":
		out.RouterCertificate = strings.TrimPrefix(homenet.Identify(ctx, r.Host, e.up.DialContext), r.Host+"|")
		return nil
	case "services", "refresh-services":
		if r.Op == "refresh-services" {
			if err := sitecheck.Update(ctx, os.Getenv("HVPN_CHECKS_DIR"), e.core.DialContext); err != nil {
				return errors.New("Не удалось обновить каталог. Сохранена проверенная версия.")
			}
		}
		out.Services = sitecheck.Current()
		if e.monitor != nil && r.Profile != "" {
			if st, err := e.core.Status(r.Profile); err == nil && st.SessionID != 0 {
				e.monitor.mu.Lock()
				cached := e.monitor.samples[r.Profile]
				e.monitor.mu.Unlock()
				if cached.session == st.SessionID && time.Since(cached.sitesAt) < time.Minute {
					out.Sites, out.SitesAt = cached.sites, cached.sitesAt.UnixMilli()
				}
			}
		}
		return nil
	case "close-diagnostic":
		e.browser.Close()
		return nil
	case "browser-diagnostic":
		sites := e.checks(r.Profile)
		st, err := e.core.Status(r.Profile)
		if err != nil || e.capture == nil || r.Index == nil || *r.Index < 0 || *r.Index >= len(sites) {
			return core.ErrLost
		}
		ticket, err := e.browser.Start(context.Background(), e.core, st, sitecheck.Decode(sites[*r.Index]))
		if err != nil {
			return err
		}
		out.Ticket = &ticket
		return nil
	case "parse":
		var nodes []descriptor
		var err error
		if r.Format == "amnezia" {
			cfg, e := links.WireGuardLink(r.Raw)
			if e != nil {
				return errors.New("Нужна ссылка Amnezia с одной полной конфигурацией WireGuard или AmneziaWG.")
			}
			if _, e = wireguard(cfg); e != nil {
				return e
			}
			out.Bundle = cfg
			return nil
		}
		if r.Format == "file" {
			nodes, err = readVPNFile(r.File)
			if err == nil {
				out.Bundle = bundleRaw(nodes[0].vpn)
			}
		} else {
			if r.Format == "" {
				out.Import = &links.Report{}
				nodes, err = parseReport(r.Raw, out.Import)
			} else {
				nodes, err = localSource(r.Format, r.Raw)
			}
		}
		if err == nil {
			out.Servers = nodes
		}
		return err
	case "validate-geo":
		if r.Format != "geoip" && r.Format != "geosite" {
			return core.ErrConfig
		}
		code := "ru"
		if r.Format == "geosite" {
			code = "category-ru"
		}
		if _, err := loadSet(r.Format+".tmp", r.Format, code); err != nil {
			return catalog.ErrGeo
		}
		for line := range e.geo {
			kind, value, _ := strings.Cut(line, ":")
			if kind == r.Format {
				if _, err := loadSet(kind+".tmp", kind, value); err != nil {
					return catalog.ErrGeo
				}
			}
		}
		return nil
	case "reload":
		e.geo = make(map[string]core.Set)
		return e.apply(r.Config)
	case "apply":
		return e.apply(r.Config)
	case "attach":
		if e.capture != nil {
			return core.ErrBusy
		}
		if len(r.Automatic) != 0 && (r.Login != nil || r.Profile != "") {
			return core.ErrConfig
		}
		dev, err := receive(r.Socket)
		if err != nil {
			return err
		}
		// Queue packets in the OS until the first route is confirmed or blocked.
		var opening error
		if r.Profile != "" {
			opening = e.selectProfile(ctx, r.Profile, false, r.Saved, &out.selectionResult, e.progress)
		} else if len(r.Automatic) != 0 {
			// Reserve every selected route before the first packet is read.
			out.Starts = e.reserveStarts(r.Automatic)
		}
		s, err := packet.Start(dev, packet.Config{Router: e.core, Mode: e.config.IPMode, Query: e.up.query})
		if err != nil {
			dev.Close()
			return err
		}
		e.capture = s
		e.startAutomatic(ctx, r.Automatic, out.Starts)
		e.startMonitor()
		return opening
	case "check":
		route, err := e.core.Route(r.Host)
		if err == nil {
			out.Route = &route
			if e.capture != nil {
				out.HTTPS = sitecheck.HTTPS(ctx, e.core, r.Host, route)
			}
		}
		return err
	case "connect", "reconnect":
		if e.capture == nil {
			return core.ErrBinding
		}
		return e.selectProfile(ctx, r.Profile, r.Op == "reconnect", r.Saved, &out.selectionResult, e.progress)
	case "access":
		return e.access(ctx, r, out)
	case "disconnect":
		return e.core.Disconnect(r.Profile)
	case "ping-source":
		return e.pingSource(ctx, r, out)
	case "ping":
		return e.ping(ctx, r, out)
	case "network-down", "network-up":
		if e.capture == nil {
			return core.ErrBinding
		}
		e.networkChanged(r.Op == "network-up")
	case "status":
	default:
		return core.ErrConfig
	}
	return nil
}
func (e *engine) run(r request) (out response) {
	err := e.execute(r, &out)
	if e.capture != nil {
		select {
		case <-e.capture.Done():
			err = core.ErrBinding
		default:
			out.Running = true
		}
	}
	if err != nil {
		switch err {
		case core.ErrAuth:
			out.Error = "Нужен корректный логин и пароль или новый одноразовый код."
		case core.ErrHostKey:
			out.Error = "Отпечаток ключа SSH не совпадает. Соединение отклонено."
		case core.ErrSSH:
			out.Error = "Сервер отклонил SSH-подключение. Проверь публичный ключ."
		case core.ErrLost:
			out.Error = "Сначала подключи профиль."
		case core.ErrEngine:
			out.Error = "Не удалось запустить VPN-движок. Проверь параметры конфигурации."
		case core.ErrTLS:
			out.Error = "Не удалось установить контрольное TLS-соединение."
		case core.ErrAccess:
			out.Error = "Не удалось выполнить проверку через сервер."
			if r.Op == "connect" || r.Op == "reconnect" || r.Op == "attach" {
				out.Error = "Не удалось подтвердить доступ ко всем обязательным сайтам профиля."
			}
		case core.ErrPolicy:
			out.Error = "Нет доступных серверов среди разрешённых протоколов. Проверь настройки профиля."
		case core.ErrNoServers, core.ErrOpen:
			out.Error = "Нет доступных серверов. Проверь сеть, ключ и настройки сервера."
		case core.ErrBinding:
			out.Error = "Системный туннель недоступен."
		case core.ErrDestination:
			out.Error = "Некорректный адрес."
		case catalog.ErrGeo:
			out.Error = "Набор GeoIP или GeoSite недоступен."
		case context.DeadlineExceeded:
			out.Error = "Время ожидания истекло."
			if r.Op == "connect" || r.Op == "reconnect" || r.Op == "attach" {
				if st, _ := e.core.Status(r.Profile); st.AccessRejected > 0 {
					out.Error = fmt.Sprintf("Время поиска истекло. Не прошли обязательную проверку сайтов — %d. Подробности в журнале.", st.AccessRejected)
				}
			}
		case core.ErrConfig:
			out.Error = "Не удалось применить правила или конфигурации. Проверь состав профиля."
		default:
			out.Error = "Не удалось выполнить команду."
			if r.Op == "parse" || r.Op == "apply" {
				out.Error = err.Error()
			}
		}
	}
	for _, p := range e.config.Profiles {
		status, _ := e.core.Status(p.ID)
		if e.monitor != nil {
			e.monitor.publish(&status, &out)
		}
		out.Status = append(out.Status, status)
	}
	if e.monitor != nil && r.Op == "status" {
		out.Collected = true
		e.monitor.collect(&out)
	}
	return
}

func main() {
	if len(os.Args) == 2 && os.Args[1] == "nearby" {
		nearby.Run(os.Stdin, os.Stdout)
		return
	}
	runTransfer()
	sitecheck.Load(os.Getenv("HVPN_CHECKS_DIR"))
	// Only stdin/stdout carry the protocol. Third-party diagnostics never enter replies.
	output := json.NewEncoder(os.Stdout)
	os.Stdout = os.Stderr
	up := &uplink{}
	up.update(nil)
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: up.resolver}
	c, err := core.New(core.Config{}, nil, up)
	if err != nil {
		return
	}
	e := engine{core: c, up: up, geo: map[string]core.Set{}}
	e.progress = func(s core.SelectionProgress) { _ = output.Encode(struct{ Progress core.SelectionProgress }{s}) }
	defer func() {
		if e.monitor != nil {
			e.monitor.cancel()
		}
		defer e.core.Close()
		if e.capture != nil {
			e.capture.Close()
		}
	}()
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(nil, 24<<20)
	for lines.Scan() {
		var r request
		if json.Unmarshal(lines.Bytes(), &r) != nil || r.Op == "stop" {
			return
		}
		if output.Encode(e.run(r)) != nil {
			return
		}
	}
}
