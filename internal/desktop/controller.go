package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"hvpn/catalog"
	"hvpn/core"
	"hvpn/drivers/openvpn"
)

const apiVersion = 4

type request struct {
	restore                            bool
	verify                             core.CandidateChecks
	push                               *openvpn.Push
	background                         bool
	holdRoutes                         []string
	AppID                              string    `json:",omitempty"`
	WiFi                               *wifiInfo `json:",omitempty"`
	Path                               string
	Body                               json.RawMessage `json:",omitempty"`
	Local                              bool
	finished                           chan error
	Version                            int
	Action, Profile, Login, Pass, Host string
}
type row struct {
	ID, Name, Kind, State, Problem, Server string
	Rules, Nodes, Archive, Disabled        int
	SavedLogin, OTP, Auto, NeedsLogin      bool
	RX, TX                                 uint64
	Seconds, MS                            int64
}
type snapshot struct {
	path                        core.Route
	Panel                       json.RawMessage `json:",omitempty"`
	Version                     int
	Service, Loaded             bool
	TUN, Problem, Notice, Route string
	Profiles                    []row
	Skipped                     int
}
type credentials struct{ u, p string }
type authKey struct{}
type pushKey struct{}

func auth(ctx context.Context, _ core.Target, saved, _ string) (string, string, error) {
	input, _ := ctx.Value(authKey{}).(credentials)
	if input.u == "" {
		input.u = saved
	}
	return input.u, input.p, nil
}

type capture struct {
	name  string
	done  <-chan struct{}
	stop  func()
	probe func() error
	cause error // Read only after done is closed.
}
type controller struct {
	board        *board
	mu           sync.Mutex
	source       func() (*catalog.Catalog, error)
	runtime      catalog.Runtime
	service      bool
	data         *catalog.Catalog
	kernel       *core.Core
	meta         []row
	issue        string
	rollback     error // Wait for a read-only network check before the next takeover.
	checkUplink  func(context.Context) error
	linkEpoch    uint64
	otherVPN     string
	tun          *capture
	mode         string
	startCapture func(*core.Core, string) (*capture, error)
	pending      map[string]context.CancelFunc
}

func (a *controller) reload() string {
	if a.tun != nil || len(a.pending) > 0 {
		return "Сначала останови системную маршрутизацию."
	}
	if a.kernel != nil {
		for _, p := range a.meta {
			s, _ := a.kernel.Status(p.ID)
			if p.ID != core.General && s.SessionID != 0 {
				return "Сначала останови подключения."
			}
		}
	}
	return a.apply(false)
}

func (a *controller) apply(live bool) string {
	c, err := a.source()
	if err != nil {
		return "Не удалось прочитать каталог Hvpn. Проверь доступ к сохранённым профилям."
	}
	cfg, err := c.Config(nil)
	if err != nil {
		return "Не удалось загрузить локальные базы GeoIP или GeoSite."
	}
	k := a.kernel
	if live && k != nil {
		cfg.IPMode = a.mode
		err = k.Apply(cfg, c.Drivers(a.runtime, a.mode))
	} else {
		k, err = c.NewCore(a.runtime)
	}
	if err != nil {
		return "Проверь формат конфигураций и правила маршрутизации."
	}
	var meta []row
	for _, p := range cfg.Profiles {
		item := row{ID: p.ID, Name: label(c.ProfileName(p.ID)), Rules: len(p.Rules), Auto: p.AutoConnect, Kind: "Xray"}
		item.SavedLogin, item.OTP = c.LoginHint(p.ID)
		for _, n := range p.Nodes {
			if n.Family == "cstp" {
				item.NeedsLogin = true
				item.Kind = "Cisco CSTP"
				item.Auto = false
			}
			switch n.Protocol {
			case "ssh":
				item.Kind = "SSH"
			case "bypass":
				item.Kind = "Bypass"
			case "wireguard":
				item.Kind = "WireGuard"
			}
			if n.Protocol == openvpn.Protocol {
				item.Kind = "OpenVPN"
				item.NeedsLogin = item.NeedsLogin || c.RequiresLogin(n.ID)
			}
			if n.Archive {
				item.Archive++
			} else {
				item.Nodes++
			}
			if n.Disabled {
				item.Disabled++
			}
		}
		meta = append(meta, item)
	}
	meta = append(meta, row{ID: core.General, Name: "Общий", Kind: "Direct", Rules: len(cfg.Block)})
	if a.kernel != nil && k != a.kernel {
		_ = a.kernel.Close()
	}
	a.mode = cfg.IPMode
	a.kernel = k
	a.data = c
	a.meta = meta
	if !live || a.pending == nil {
		a.pending = make(map[string]context.CancelFunc)
	}
	a.issue = ""
	return ""
}

func label(name string) string {
	if strings.Contains(name, "://") || len(name) > 240 {
		return "Скрыто"
	}
	return name
}
func connectionProblem(state core.Status) string {
	if state.LastError == context.DeadlineExceeded.Error() && state.AccessRejected > 0 {
		return fmt.Sprintf("Время поиска истекло. Не прошли обязательную проверку сайтов — %d. Подробности в истории переключений.", state.AccessRejected)
	}
	return describe(state.LastError)
}

func describe(reason string) string {
	switch reason {
	case "":
		return ""
	case core.ErrPolicy.Error():
		return "Нет доступных серверов среди разрешённых протоколов. Проверь настройки профиля."
	case core.ErrNoServers.Error():
		return "Ни один сервер не прошёл проверку подключения."
	case core.ErrLatency.Error():
		return "При открытии соединения задержка превысила порог."
	case core.ErrAccess.Error():
		return "Не удалось подтвердить доступ ко всем обязательным сайтам профиля. Подробности в истории переключений."
	case context.DeadlineExceeded.Error():
		return "Истекло время ожидания ответа."
	case core.ErrTLS.Error():
		return "Не удалось установить контрольное TLS-соединение."
	case core.ErrOpen.Error():
		return "Не удалось открыть соединение через выбранный сервер."
	case core.ErrHostKey.Error():
		return "Отпечаток SSH-сервера не совпадает. Проверь его на самом сервере."
	case core.ErrSSH.Error():
		return "Сервер не принял SSH-подключение. Проверь логин и публичный ключ Hvpn."
	case core.ErrAuth.Error():
		return "Проверь логин и пароль или введи новый код."
	case core.ErrBinding.Error():
		return "Не удалось привязать соединение к сетевому интерфейсу."
	case core.ErrEngine.Error():
		return "Сетевой процесс не запустился или завершился."
	case core.ErrConfig.Error(), core.ErrProtocol.Error():
		return "Проверь совместимость конфигурации."
	case core.ErrLost.Error():
		return "Туннель прервался."
	default:
		return "Не удалось установить соединение."
	}
}

func (a *controller) status(notice string) snapshot {
	s := snapshot{Version: apiVersion, Service: a.service, Problem: a.issue, Loaded: a.kernel != nil,
		Profiles: []row{}, Notice: notice}
	if a.rollback != nil {
		s.Problem = recoveryMessage(a.rollback)
	}
	if a.tun != nil {
		s.TUN = a.tun.name
	}
	if a.kernel == nil {
		return s
	}
	s.Skipped = a.data.Summary().Skipped
	for _, m := range a.meta {
		state, _ := a.kernel.Status(m.ID)
		m.State = string(state.State)
		if state.State == core.Failed {
			m.Problem = connectionProblem(state)
		}
		if _, ok := a.pending[m.ID]; ok && (state.State == core.Idle || state.State == core.Failed) {
			m.State = "connecting"
			m.Problem = ""
		}
		if m.ID == core.General && a.tun == nil {
			m.State = "idle"
		}
		m.RX = state.Received
		m.TX = state.Sent
		m.MS = -1
		if state.Measured {
			m.MS = state.Latency.Milliseconds()
		}
		if !state.ConnectedAt.IsZero() {
			m.Seconds = int64(time.Since(state.ConnectedAt).Seconds())
		}
		if state.NodeID != "" {
			m.Server = label(a.data.ServerName(m.ID, state.NodeID))
		}
		s.Profiles = append(s.Profiles, m)
	}
	return s
}

func (a *controller) connect(r request) string {
	k := a.kernel
	if _, busy := a.pending[r.Profile]; busy {
		return "Для профиля уже выполняется операция."
	}
	s, err := k.Status(r.Profile)
	if err != nil || r.Profile == core.General {
		return "Такого VPN-профиля нет."
	}
	if s.SessionID != 0 && r.Action != "reconnect" {
		if r.finished != nil {
			r.finished <- nil
		}
		return ""
	}
	lifetime := context.Background()
	if a.board != nil {
		lifetime = a.board.ctx
	}
	ctx, cancel := context.WithTimeout(context.WithValue(lifetime, authKey{}, credentials{r.Login, r.Pass}), 8*time.Minute)
	ctx = context.WithValue(ctx, pushKey{}, r.push)
	id := r.Profile
	a.pending[id] = cancel
	finished := r.finished
	link := a.tun
	opts := core.Selection{Reconnect: r.Action == "reconnect", Candidates: r.verify, FirstReady: r.verify.Verify != nil}
	if r.restore && !opts.Reconnect {
		opts.SavedNode = k.LastSuccessful()[id]
		if opts.SavedNode == "" {
			opts.SavedNode = a.data.LastSuccessful()[id]
		}
	}
	go func() {
		defer cancel()
		result := k.Select(ctx, id, opts)
		if s.SessionID == 0 && ctx.Err() == nil && (errors.Is(result, core.ErrNoServers) || errors.Is(result, core.ErrOpen) || errors.Is(result, core.ErrBinding)) {
			a.recheck(link)
		}
		a.mu.Lock()
		delete(a.pending, id)
		if a.rollback != nil {
			result = a.rollback
		}
		a.mu.Unlock()
		if finished != nil {
			finished <- result
		}
	}()
	return ""
}
func (a *controller) stopAll() {
	a.linkEpoch++
	if a.tun != nil {
		a.tun.stop()
		a.tun = nil
	}
	for _, cancel := range a.pending {
		cancel()
	}
	if a.kernel != nil {
		for _, p := range a.meta {
			if p.ID != core.General {
				_ = a.kernel.Disconnect(p.ID)
			}
		}
	}
}

func uplinkMessage(err error) string {
	switch err {
	case errUplink:
		return "Нет прямого маршрута IPv4 через Wi-Fi или Ethernet. Ждём сеть для автоматического подключения."
	case errUplinkLost:
		return "Пропал прямой маршрут через физическую сеть. Маршрутизация возобновится автоматически после восстановления сети."
	case errInternet:
		return "Нет подключения к интернету. Маршрутизация возобновится автоматически после восстановления сети."
	}
	return ""
}

func recoveryMessage(err error) string {
	if msg := uplinkMessage(err); msg != "" {
		return msg
	}
	if msg := dnsMessage(err); msg != "" {
		return msg + " Повторим подключение автоматически."
	}
	return "Системная маршрутизация прервана. Повторим подключение автоматически."
}

// Checks can outlive a manual disconnect or a replacement capture. Never
// tear down a different TUN because the previous one's probe completed late.
func (a *controller) recheck(link *capture) error {
	if link == nil || link.probe == nil {
		return nil
	}
	err := link.probe()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tun != link {
		return a.rollback
	}
	select {
	case <-link.done:
		// The broker already released the link. Let its watcher publish the
		// specific route/DNS cause, not a canceled probe's generic timeout.
		return link.cause
	default:
	}
	if err != nil {
		a.stopAll()
		a.rollback = err
	}
	return a.rollback
}

func dnsMessage(err error) string {
	switch err {
	case errDNS:
		return "Не удалось определить DNS текущей сети. Проверь подключение к сети."
	case errDNSSetup:
		return "В списке DNS-серверов macOS нет временной записи Hvpn."
	case errDNSPriority:
		return "DNS Hvpn зарегистрирован, но macOS выбрала другой DNS по умолчанию."
	case errDNSRead:
		return "Не удалось проверить приоритет DNS в macOS."
	}
	return ""
}

func (a *controller) handle(r request) snapshot {
	if r.Action == "panel" && r.Version == apiVersion && a.board != nil {
		return a.board.handle(r)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.Version != apiVersion {
		return a.status("Версии приложения и службы различаются. Обнови пакет.")
	}
	if a.board != nil && a.board.ctx.Err() != nil {
		return a.status("Приложение закрывается.")
	}
	if !a.service || r.Action == "status" {
		return a.status("")
	}
	if r.Action == "reload" {
		issue := a.reload()
		if a.kernel == nil {
			a.issue = issue
		}
		return a.status(issue)
	}
	if a.kernel == nil {
		return a.status(a.issue)
	}
	switch r.Action {
	case "connect", "reconnect", "tun-on":
		if a.rollback != nil && r.background {
			return a.status(recoveryMessage(a.rollback))
		}
		if a.tun == nil && a.board != nil && a.board.modePending.Load() {
			if problem := a.reload(); problem != "" {
				return a.status(problem)
			}
			a.board.modePending.Store(false)
		}
		if r.Action != "tun-on" {
			if _, err := a.kernel.Status(r.Profile); err != nil || r.Profile == core.General {
				return a.status("Такого VPN-профиля нет.")
			}
		}
		if a.tun == nil {
			if a.startCapture == nil {
				return a.status("Системная маршрутизация недоступна.")
			}
			a.linkEpoch++
			a.issue = ""
			retrying := a.rollback != nil || r.background
			a.rollback = nil
			a.kernel.HoldRoutes(r.holdRoutes)
			link, err := a.startCapture(a.kernel, a.mode)
			// The broker has installed the routes and temporary resolver. Test
			// the actual outbound path before publishing a TUN or starting OTP.
			if err == nil {
				if link.probe != nil {
					err = link.probe()
				}
				select {
				case <-link.done:
					err = link.cause
					if err == nil {
						err = errRoute
					}
				default:
				}
				if err != nil {
					link.stop()
				}
			}
			if err != nil {
				if msg := uplinkMessage(err); msg != "" {
					a.rollback = err
					return a.status(msg)
				}
				// A broker interrupted during setup can report a closed
				// socket instead of a specific routing or DNS error.
				if err == errDNS || retrying {
					a.rollback = err
					return a.status(recoveryMessage(err))
				}
				if msg := dnsMessage(err); msg != "" {
					a.issue = msg
					if err == errDNSPriority && a.otherVPN != "" {
						msg += " Обнаружен другой VPN — " + a.otherVPN + "."
					}
					return a.status(msg)
				}
				switch err {
				case errConflict:
					return a.status("Не удалось выделить свободный интерфейс TUN.")
				case errRoute:
					return a.status("Не удалось получить приоритет маршрутов IPv4 и IPv6. Проверь доступность физической сети и настройки других VPN.")
				default:
					return a.status("Не удалось открыть интерфейс TUN. Проверь системную службу.")
				}
			}
			a.tun = link
			go func() {
				<-link.done
				a.mu.Lock()
				defer a.mu.Unlock()
				if a.tun == link {
					a.stopAll()
					a.rollback = link.cause
					if a.rollback == nil {
						a.rollback = errRoute
					}
				}
			}()
		}
		if r.Action != "tun-on" {
			return a.status(a.connect(r))
		}
	case "disconnect":
		if cancel := a.pending[r.Profile]; cancel != nil {
			cancel()
		}
		if a.kernel.Disconnect(r.Profile) != nil {
			return a.status("Не удалось завершить сеанс.")
		}
	case "stop":
		a.stopAll()
		a.rollback = nil
		a.issue = ""
	case "route":
		target, err := a.kernel.Route(strings.TrimSpace(r.Host))
		if err != nil {
			return a.status("Введи домен или IP без порта и пути.")
		}
		s := a.status("")
		s.path = target
		switch target.Action {
		case core.Block:
			s.Route = "Заблокировано"
		case core.Direct:
			s.Route = "Общий · напрямую"
		case core.Via:
			s.Route = label(a.data.ProfileName(target.ProfileID))
		}
		return s
	default:
		return a.status("Неизвестная команда.")
	}
	return a.status("")
}

func (a *controller) close() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.stopAll()
	if a.kernel != nil {
		_ = a.kernel.Close()
	}
}

func newController(service bool, rt catalog.Runtime) *controller {
	a := &controller{source: catalog.Existing, runtime: rt, service: service}
	a.issue = a.reload()
	return a
}
