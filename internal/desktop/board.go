package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hvpn/catalog"
	"hvpn/core"
	"hvpn/internal/homenet"
	"hvpn/internal/sitecheck"
)

type object = map[string]any
type settings struct {
	DisableIPCheck                                                                                                               bool
	IPMode                                                                                                                       string
	SwitchThresholdMs, ProbeConcurrency, SubscriptionRefreshMinutes, GeoRefreshHours, PingIntervalSeconds, SwitchCooldownSeconds int
}
type server struct {
	ID                 string
	Enabled, Supported bool
	Priority           int
	Filtered           bool
}
type configuration struct {
	ID, Kind, SourceID                  string
	Enabled, SourceConfigured, Imported bool
	Servers                             []server
	OpenVPNRoutes                       object
	OpenVPNRulesImported                bool
}
type profile struct {
	ID, Type, Username string
	AutoConnect        bool
	NetworkFilters     []homenet.Filter
	Configs            []configuration
	Archive            []server
	AccessChecks       []accessSite
}
type librarySource struct {
	ID, Type, Kind string
	Servers        []server
}
type preferences struct {
	SourceLibrary []librarySource
	Settings      settings
	Profiles      []profile
}

func (p preferences) profile(id string) profile {
	for _, row := range p.Profiles {
		if row.ID == id {
			return row
		}
	}
	return profile{}
}

type publication struct {
	Revision    int
	State       json.RawMessage
	Geo, Result object
	Error       string
	prefs       preferences
}
type commandData struct {
	TestHTTPS                                                              bool
	Name, URL, Fingerprint                                                 string
	Create                                                                 bool
	refreshIDs                                                             map[string]bool
	restore                                                                bool // Only the initial autoconnect pass may restore a saved subscription.
	Action, ProfileID, ConfigID, ServerID, CheckID, Username, Secret, Host string
}
type board struct {
	browser                 sitecheck.Browser
	exits                   map[string]*exitStats
	mu                      sync.Mutex
	a                       *controller
	id, dir, program        string
	pub                     publication
	ctx                     context.Context
	modePending             atomic.Bool
	problem                 string
	ops                     []object
	probes, access, latency map[string]object
	log                     journal
	jobs                    map[string]context.CancelFunc
	wanted, waitAuth        map[string]bool
	conditions              map[string]networkDecision
	probeNetwork            networkProbe
	wifi                    wifiInfo
	wifiUpdated             time.Time
	retry, measured         map[string]time.Time
	retryDelay              map[string]time.Duration
	probeAfter              time.Time
	probeDelay              time.Duration
	restored                map[string]uint64
	last                    map[string]core.Status
	traffic, reports        map[string]object
}

func newBoard(ctx context.Context, a *controller, home, program string) *board {
	b := &board{exits: make(map[string]*exitStats), a: a, ctx: ctx, id: rand.Text(), dir: filepath.Join(home, ".hvpn-desktop"), program: program,
		probes: map[string]object{}, access: map[string]object{}, latency: map[string]object{}, jobs: map[string]context.CancelFunc{},
		conditions: map[string]networkDecision{}, wanted: map[string]bool{}, waitAuth: map[string]bool{}, retry: map[string]time.Time{}, retryDelay: map[string]time.Duration{}, measured: map[string]time.Time{},
		restored: map[string]uint64{}, last: map[string]core.Status{}, traffic: map[string]object{}, reports: map[string]object{}, ops: []object{}}
	if !a.service {
		b.id = "local"
	}
	a.board = b
	a.source = func() (*catalog.Catalog, error) { return catalog.Import(b.dir) }
	sitecheck.Load(b.dir)
	b.log.load(b.dir)
	return b
}

// Only allowlisted operations reach the packaged importer. Never pass a
// password, one-time code, API request path or user-controlled argv to it.
func (b *board) manage(ctx context.Context, op string, body any) (publication, string) {
	var pub publication
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	raw, err := json.Marshal(object{"op": op, "data": body})
	if err != nil {
		return pub, "Некорректные параметры запроса."
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/python3", "-IBS", b.program)
	cmd.Env = []string{"HOME=" + filepath.Dir(b.dir), "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_CTYPE=UTF-8"}
	if exe, err := os.Executable(); err == nil && !strings.HasSuffix(exe, ".test") {
		cmd.Env = append(cmd.Env, "HVPN_PARSER="+exe)
	}
	cmd.Stdin = bytes.NewReader(raw)
	output, err := cmd.Output()
	if err != nil || json.Unmarshal(output, &pub) != nil {
		return pub, "Не удалось запустить модуль импорта. Проверь Python 3 из Command Line Tools."
	}
	if pub.Error != "" {
		return pub, pub.Error
	}
	if json.Unmarshal(pub.State, &pub.prefs) != nil || len(pub.prefs.Profiles) == 0 {
		return pub, "Не удалось проверить каталог профилей."
	}
	return pub, ""
}

// Called with the panel lock. A failed edit remains visible and repairable;
// a bad rule cannot replace the last valid set of live routes.
func (b *board) publish(pub publication) {
	if b.ctx.Err() != nil || pub.Revision < b.pub.Revision {
		return
	}
	b.pub = pub
	for id, x := range b.exits {
		if b.pub.prefs.profile(id).ID == "" {
			b.forgetExit(id)
		} else if b.pub.prefs.Settings.DisableIPCheck {
			x.resetIP()
		}
	}
	b.problem = ""
	if !b.a.service {
		return
	}
	a := b.a
	a.mu.Lock()
	defer a.mu.Unlock()
	live := a.tun != nil || len(a.pending) > 0 || a.kernel != nil && pub.prefs.Settings.IPMode == a.mode
	b.problem = a.apply(live)
	if b.problem != "" {
		return
	}
	b.modePending.Store(live && pub.prefs.Settings.IPMode != a.mode)
	for id := range b.wanted {
		if pub.prefs.profile(id).ID == "" {
			delete(b.wanted, id)
			b.clearRetry(id)
		}
	}
	for key, v := range b.access {
		id, cid, _ := strings.Cut(key, ":")
		valid := false
		for _, check := range pub.prefs.profile(id).AccessChecks {
			if check.ID == cid && v["url"] == check.URL && v["mode"] == check.Mode && v["service"] == check.Service {
				valid = true
			}
		}
		if !valid {
			delete(b.access, key)
		}
	}
}
func (b *board) initialize() string {
	op := "read"
	if b.a.service {
		op = "seed"
	}
	pub, msg := b.manage(b.ctx, op, nil)
	if msg == "" {
		b.publish(pub)
	} else {
		b.problem = msg
	}
	return msg
}

func panelReply(status int, data object) snapshot {
	out, _ := json.Marshal(object{"status": status, "data": data})
	return snapshot{Version: apiVersion, Panel: out}
}
func failure(msg string) snapshot {
	code := 400
	if msg == "revision_conflict" {
		code = 409
		msg = "Настройки уже изменились. Повтори действие."
	}
	return panelReply(code, object{"error": msg})
}
func (b *board) handle(r request) snapshot {
	u, err := url.ParseRequestURI(r.Path)
	if err != nil || !strings.HasPrefix(u.Path, "/api/hvpn/") {
		return failure("Неизвестный раздел.")
	}
	op := strings.TrimPrefix(u.Path, "/api/hvpn/")
	// Older hvpnctl versions re-encoded a missing body as JSON null.
	// A state read must never reach the editor, including during local handover.
	if bytes.Equal(bytes.TrimSpace(r.Body), []byte("null")) {
		r.Body = nil
	}
	var d commandData
	if len(r.Body) > 0 && json.Unmarshal(r.Body, &d) != nil {
		return failure("Некорректный запрос.")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx.Err() != nil {
		return failure("Приложение закрывается.")
	}
	if len(b.pub.State) == 0 {
		if msg := b.initialize(); msg != "" {
			return failure(msg)
		}
	}
	if r.Local && b.a.service && len(r.Body) > 0 {
		return failure("Служба запущена. Дождись обновления страницы.")
	}
	if r.WiFi != nil && (op == "state" || op == "current-network") {
		b.wifi = *r.WiFi
		b.wifiUpdated = time.Now().Round(0)
	}
	switch op {
	case "current-network":
		if b.probeNetwork == nil {
			return failure("Для проверки сети нужна служба Hubble.")
		}
		wifi := b.wifi
		b.mu.Unlock()
		n, online := b.probeNetwork(b.ctx, nil, wifi)
		b.mu.Lock()
		if !online {
			return failure("Подключись к сети Wi-Fi или Ethernet и повтори попытку.")
		}
		return panelReply(200, object{"network": n})
	case "preview-source":
		b.mu.Unlock()
		pub, msg := b.manage(b.ctx, op, r.Body)
		b.mu.Lock()
		if msg != "" {
			return failure(msg)
		}
		return panelReply(200, pub.Result)
	case "service-catalog":
		return panelReply(200, object{"catalog": sitecheck.Current()})
	case "refresh-services":
		k, _ := b.status(d.ProfileID)
		if k == nil || !b.a.service {
			return failure("Сначала запусти маршрутизацию.")
		}
		b.mu.Unlock()
		err := sitecheck.Update(b.ctx, b.dir, k.DialContext)
		b.mu.Lock()
		if err != nil {
			return failure("Не удалось обновить каталог. Сохранена проверенная версия.")
		}
		return panelReply(200, object{"catalog": sitecheck.Current()})
	case "close-diagnostic":
		b.browser.Close()
		return panelReply(200, object{"ok": true})
	case "browser-diagnostic":
		k, st := b.status(d.ProfileID)
		if k == nil || !b.a.service || !b.wanted[d.ProfileID] {
			return failure("Сначала подключи VPN-профиль.")
		}
		for _, s := range b.pub.prefs.profile(d.ProfileID).AccessChecks {
			if s.ID == d.CheckID {
				ticket, err := b.browser.Start(b.ctx, k, st, s)
				if err != nil {
					return failure("Нужен подключённый профиль и публичный HTTPS-адрес без порта.")
				}
				return panelReply(200, object{"ticket": ticket})
			}
		}
		return failure("Список проверок изменился.")
	case "history":
		return b.log.page(u.Query())
	case "reload-catalog":
		// An encrypted transfer is committed locally by the user application.
		// Read only the already validated, public view back into the running board.
		pub, msg := b.manage(b.ctx, "read", nil)
		if msg != "" {
			return failure(msg)
		}
		if pub.Revision > b.pub.Revision {
			b.publish(pub)
		}
	case "state", "source", "vless", "vless/batch", "import", "copy-profile", "create-source":
		if op != "state" || len(r.Body) > 0 {
			if !b.a.service && !r.Local {
				return failure("Связь со службой потеряна. Дождись обновления страницы.")
			}
			pub, msg := b.manage(b.ctx, op, r.Body)
			if msg != "" {
				return failure(msg)
			}
			b.publish(pub)
		}
	case "route":
		if !b.a.service {
			return failure("Системная служба недоступна.")
		}
		s := b.a.handle(request{Version: apiVersion, Action: "route", Host: d.Host})
		if s.Notice != "" {
			return failure(s.Notice)
		}
		result := object{"route": s.Route}
		if d.TestHTTPS && s.TUN != "" {
			k, _ := b.status(s.path.ProfileID)
			if k != nil {
				b.mu.Unlock()
				result["https"] = sitecheck.HTTPS(b.ctx, k, strings.TrimSpace(d.Host), s.path)
				b.mu.Lock()
			}
		}
		return panelReply(200, result)
	case "action":
		if !b.a.service {
			if !r.Local || (d.Action != "refresh-config" && d.Action != "save-source" && d.Action != "refresh-source") {
				return failure("Для этой команды установи службу из Hvpn.pkg.")
			}
			op := d.Action
			if op == "refresh-config" {
				op = "refresh"
			}
			pub, msg := b.manage(b.ctx, op, r.Body)
			if msg != "" {
				return failure(msg)
			}
			b.publish(pub)
			break
		}
		operation, msg := b.submit(d, false)
		if msg != "" {
			return failure(msg)
		}
		return b.envelope(operation, true)
	default:
		return failure("Неизвестная команда.")
	}
	same := op == "state" && len(r.Body) == 0 && u.Query().Get("instance") == b.id && u.Query().Get("revision") == strconv.Itoa(b.pub.Revision)
	return b.envelope(nil, !same)
}

func (b *board) status(id string) (*core.Core, core.Status) {
	b.a.mu.Lock()
	k := b.a.kernel
	b.a.mu.Unlock()
	if k == nil {
		return nil, core.Status{}
	}
	st, _ := k.Status(id)
	return k, st
}
func milliseconds() int64 { return time.Now().UnixMilli() }
func fresh(x object) bool { until, _ := x["validUntil"].(int64); return until > milliseconds() }
func expiring(rows map[string]object) map[string]object {
	out := make(map[string]object, len(rows))
	for k, r := range rows {
		if _, ok := r["validUntil"]; ok && !fresh(r) {
			out[k] = object{"status": "stale"}
		} else {
			out[k] = r
		}
	}
	return out
}
func (b *board) envelope(op object, includeState bool) snapshot {
	a := b.a
	a.mu.Lock()
	s := a.status("")
	mode := a.mode
	link := a.tun
	catalogue := a.data
	otherVPN := a.otherVPN
	paused := a.rollback != nil
	a.mu.Unlock()
	active := s.TUN != ""
	problem := b.problem
	if problem == "" || paused {
		problem = s.Problem
	}
	if !s.Service {
		mode = b.pub.prefs.Settings.IPMode
	}
	ready := object{"local": !s.Service, "activated": b.activated(), "otherVPN": otherVPN, "problem": problem, "daemon": s.Service,
		"ipModeControl": true, "operationDetails": true, "autoRecovery": s.Service, "autoConnect": true,
		"geoUpdates": s.Service, "vlessImport": true, "vlessProfileImport": true, "vlessBatchImport": true,
		"profileLatency": true, "probeConcurrency": true, "profileCopy": true,
		"openvpn": s.Service, "xray": s.Service}
	profiles := object{}
	for _, p := range b.pub.prefs.Profiles {
		requested := b.wanted[p.ID]
		row := object{"status": "off", "requested": requested, "networkPaused": b.pausedByNetwork(p.ID) && !requested}
		profiles[p.ID] = row
		if catalogue != nil && (p.Type == "ssh" || p.Type == "wireguard") {
			row["clientPublicKey"] = catalogue.ClientPublicKey(p.ID)
		}
		for _, m := range s.Profiles {
			if m.ID != p.ID {
				continue
			}
			_, st := b.status(p.ID)
			on := m.State == "connected" || m.State == "reconnecting" && st.SessionID != 0
			switch {
			case on:
				row["status"] = "on"
			case m.State == "connecting" || m.State == "reconnecting":
				row["status"] = "connecting"
			case m.State == "failed":
				row["status"] = "error"
			}
			row["error"] = m.Problem
			if progress := st.Progress; progress.Stage != "" {
				row["selection"] = object{"stage": progress.Stage, "checked": progress.Checked, "total": progress.Total, "reason": describe(progress.Reason)}
			}
			if requested && p.Type == "subscription" && on && st.State == core.Reconnecting && st.Progress.Stage != "" {
				row["recovery"] = object{"state": "connecting"}
			} else if requested && p.ID != core.General && (!on || b.retryDelay[p.ID] != 0) && m.State != "connecting" && !m.NeedsLogin {
				row["recovery"] = object{"state": "waiting", "retryInSeconds": max(0, int(time.Until(b.retry[p.ID]).Seconds()))}
			}
			if p.ID == core.General && active {
				row["status"] = "direct"
			}
			if b.waitAuth[p.ID] || st.LastError == core.ErrAuth.Error() && !on && m.State == "failed" {
				row["status"] = "auth_required"
			}
			if on {
				if x := b.exits[p.ID]; x != nil && active && x.link == link && x.session == st.SessionID {
					row["egress"] = x.summary(time.Now(), b.pub.prefs.Settings.DisableIPCheck)
				}
				row["receivedBytes"], row["sentBytes"] = m.RX, m.TX
				if !st.ConnectedAt.IsZero() {
					row["connectedAt"] = st.ConnectedAt.UnixMilli()
				}
			} else {
				for key, value := range b.traffic[p.ID] {
					row[key] = value
				}
			}
			if p.Type == "subscription" && on {
				row["selectedServerId"] = st.NodeID
				if m.MS >= 0 {
					row["latency"] = m.MS
				}
				if sample := b.probes[p.ID+":"+st.NodeID]; sample != nil {
					if fresh(sample) {
						row["latency"] = sample["latency"]
					} else if sample["status"] != "checking" {
						delete(row, "latency")
					}
				}
				row["selectionReason"] = choiceReason(b.withProbe(st), b.pub.prefs.Settings)
			} else {
				row["latencyProbe"] = b.latency[p.ID]
				if p.Type == "openvpn" {
					row["needsLogin"] = m.NeedsLogin
					if on {
						row["selectedConfigId"] = st.NodeID
					}
					row["statusFresh"] = true
					row["tunnelConnected"], row["routingReady"] = on, on && active
					if work := b.reports[p.ID]; work != nil {
						work["active"] = on && st.NodeID == work["configId"]
						work["routesReady"] = on && active && st.NodeID == work["configId"]
						row["workRoutes"] = work
					}
					row["accessStatus"] = "unchecked"
					for _, check := range p.AccessChecks {
						x := b.access[p.ID+":"+check.ID]
						if !on || x == nil {
							continue
						}
						if !fresh(x) {
							row["accessStatus"] = "stale"
							continue
						}
						if x["status"] == "available" {
							row["accessStatus"] = "available"
							break
						}
						if x["status"] == "error" {
							row["accessStatus"] = "unavailable"
						}
					}
				}
			}
		}
	}
	ip := object{"saved": b.pub.prefs.Settings.IPMode, "pending": active && b.modePending.Load()}
	if active {
		ip["active"] = mode
	}
	geo := b.pub.Geo
	geo["serviceReady"] = s.Service
	if problem == "" && active {
		geo["pending"] = false
		geo["activeVersion"] = geo["version"]
	}
	runtime := object{"profiles": profiles, "ipMode": ip, "geodata": geo, "enforcementActive": active, "waitingForNetwork": paused && len(b.wanted) != 0,
		"serverProbes": expiring(b.probes), "accessResults": expiring(b.access), "serviceCatalog": sitecheck.Current()}
	var state json.RawMessage
	if includeState {
		state = b.pub.State
		if catalogue != nil {
			keys := map[string]string{}
			for _, item := range b.pub.prefs.SourceLibrary {
				if key := catalogue.SourcePublicKey(item.ID); key != "" {
					keys[item.ID] = key
				}
			}
			ready["sourcePublicKeys"] = keys
		}
	}
	return panelReply(200, object{"instanceId": b.id, "state": state, "revision": b.pub.Revision,
		"runtime": runtime, "readiness": ready, "operations": b.ops, "operation": op, "initialized": true})
}

func savePrivate(dir, name string, data any) error {
	bytes, err := json.Marshal(data)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, writeErr := file.Write(bytes)
	closeErr := file.Close()
	if err = errors.Join(writeErr, closeErr); err != nil {
		return err
	}
	return os.Rename(file.Name(), filepath.Join(dir, name))
}
