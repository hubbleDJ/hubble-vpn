package sitecheck

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/html"
	"hvpn/core"
)

const (
	Pass       = "ok"
	Partial    = "partial"
	Unverified = "unverified" // The video page loaded but supplied no usable stream URL.
	Failed     = "failed"
	Skipped    = "skipped"
)

type Step struct {
	Label, Host, State, Note string
	Status                   int
	MS                       int64
	Route, Profile           string
}
type Report struct {
	State  string
	Mode   string
	Name   string
	Status int
	MS     int64
	Steps  []Step
	Err    error `json:"-"`
}
type Options struct {
	Full      bool
	Candidate bool
	Route     func(string) (core.Route, error)
}

func (r Report) Blocks() bool { return r.Mode == Required && (r.State == Failed || r.State == Partial) }
func (r Report) Summary() string {
	for _, s := range r.Steps {
		if s.State == r.State && s.State != Pass {
			return s.Note
		}
	}
	return ""
}
func (r *Report) add(s Step) {
	if s.State == Failed || s.State == Partial && r.State != Failed || s.State == Unverified && r.State == Pass {
		r.State = s.State
	}
	r.Steps = append(r.Steps, s)
}

type resource struct{ kind, address string }
type response struct {
	data []byte
	url  *url.URL
	typ  string
}

func (s Service) redirect(req *http.Request, via []*http.Request) error {
	if len(via) > 4 {
		return http.ErrUseLastResponse
	}
	u := req.URL
	first := via[0].URL
	if u.User != nil || len(u.String()) > 8192 || u.Scheme != "https" && u.Scheme != first.Scheme {
		return http.ErrUseLastResponse
	}
	if strings.EqualFold(first.Host, u.Host) || s.validURL(u) {
		return nil
	}
	return http.ErrUseLastResponse
}

func checkResponse(kind string, status int, res response) (string, string) {
	code := http.StatusText(status)
	if status == 401 || status == 407 || status == 429 || status == 404 && kind == "API" {
		if status == 429 {
			return Partial, "Слишком много запросов"
		}
		if status == 404 {
			return Partial, "Метод API не найден"
		}
		return Partial, "Требуется вход"
	}
	if status >= 300 && status < 400 {
		return Partial, "Переход за пределы проверяемого сайта или цикл"
	}
	body := res.data
	text := strings.ToLower(string(body[:min(len(body), 65536)]))
	if strings.Contains(text, "<title>just a moment") || strings.Contains(text, "/cdn-cgi/challenge-platform/") || strings.Contains(text, "<title>captcha") || strings.Contains(text, "<title>access denied") || strings.Contains(text, "<title>verify you are human") {
		return Partial, "Проверка посетителя или CAPTCHA"
	}
	if status < 200 || status >= 300 {
		if status == 403 || status == 451 {
			return Failed, "Доступ ограничен"
		}
		return Failed, code
	}
	if kind == "Страница" && status == 204 {
		return Pass, "Без содержимого"
	}
	if len(body) == 0 {
		return Failed, "Пустой ответ"
	}
	if res.url != nil && (kind == "Страница" || kind == "API") {
		path := strings.ToLower(res.url.Path)
		if strings.Contains(path, "/login") || strings.Contains(path, "/signin") || strings.Contains(path, "/challenge/") {
			return Partial, "Страница входа или подтверждения"
		}
	}
	switch kind {
	case "API":
		if !json.Valid(body) {
			return Partial, "API не вернул ожидаемый JSON"
		}
	case "JavaScript":
		if strings.Contains(res.typ, "html") || strings.HasPrefix(strings.TrimSpace(text), "<") {
			return Failed, "Вместо скрипта получена страница"
		}
	case "Изображение":
		if !strings.HasPrefix(res.typ, "image/") && !strings.HasPrefix(http.DetectContentType(body), "image/") {
			return Failed, "Не получено изображение"
		}
	case "Видео":
		if len(body) < 1024 || !strings.HasPrefix(res.typ, "video/") && !strings.HasPrefix(res.typ, "audio/") {
			return Failed, "Медиафрагмент не получен"
		}
	}
	return Pass, ""
}

func fetch(ctx context.Context, d Dial, s Service, item resource, limit int, detail bool) (response, []Step, error) {
	var out response
	req, err := http.NewRequestWithContext(ctx, "GET", item.address, nil)
	if err != nil || d == nil {
		return out, []Step{{Label: item.kind, State: Failed, Note: "Некорректный адрес"}}, core.ErrConfig
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 HubbleVPN/1.0 (availability check)")
	if item.kind == "Видео" {
		req.Header.Set("Range", "bytes=0-16383")
	}
	var mu sync.Mutex
	var steps []Step
	var tlsStart, dnsStart time.Time
	var tlsHost, dnsHost string
	add := func(label, host string, start time.Time, err error) {
		if !detail || host == "" {
			return
		}
		step := Step{Label: label, Host: host, State: Pass, MS: time.Since(start).Milliseconds()}
		if err != nil {
			step.State = Failed
			step.Note = "Нет соединения"
		}
		steps = append(steps, step)
	}
	t := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 65536, TLSHandshakeTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
			now := time.Now()
			conn, err := d(ctx, n, a)
			mu.Lock()
			defer mu.Unlock()
			tlsHost, _, _ = net.SplitHostPort(a)
			add("TCP", tlsHost, now, err)
			return conn, err
		}}
	defer t.CloseIdleConnections()
	trace := &httptrace.ClientTrace{
		DNSStart: func(i httptrace.DNSStartInfo) { mu.Lock(); defer mu.Unlock(); dnsStart, dnsHost = time.Now(), i.Host },
		DNSDone: func(i httptrace.DNSDoneInfo) {
			mu.Lock()
			defer mu.Unlock()
			if !dnsStart.IsZero() && strings.EqualFold(dnsHost, req.URL.Hostname()) {
				add("DNS", dnsHost, dnsStart, i.Err)
			}
		},
		TLSHandshakeStart: func() { mu.Lock(); defer mu.Unlock(); tlsStart = time.Now() },
		TLSHandshakeDone:  func(c tls.ConnectionState, e error) { mu.Lock(); defer mu.Unlock(); add("TLS", tlsHost, tlsStart, e) },
	}
	h := http.Client{Timeout: 9 * time.Second, Transport: t, CheckRedirect: s.redirect}
	started := time.Now()
	res, err := h.Do(req.WithContext(httptrace.WithClientTrace(ctx, trace)))
	step := Step{Label: item.kind, Host: req.URL.Hostname()}
	if res != nil {
		defer res.Body.Close()
		step.Host = res.Request.URL.Hostname()
		step.Status = res.StatusCode
		out.url = res.Request.URL
		out.typ = strings.ToLower(res.Header.Get("Content-Type"))
		if err == nil {
			out.data, err = io.ReadAll(io.LimitReader(res.Body, int64(limit)))
		}
	}
	step.MS = time.Since(started).Milliseconds()
	if err != nil {
		step.State, step.Note = Failed, "Соединение прервано"
		var timeout net.Error
		var dns *net.DNSError
		var cert *tls.CertificateVerificationError
		switch {
		case errors.As(err, &timeout) && timeout.Timeout():
			step.Note = "Истекло время ожидания"
		case errors.As(err, &dns):
			step.Note = "Ошибка DNS"
		case errors.As(err, &cert):
			step.Note = "Сертификат TLS не прошёл проверку"
		case errors.Is(err, core.ErrBlocked):
			step.Note = "Соединение заблокировано"
		case errors.Is(err, core.ErrLost):
			step.Note = "Сеанс закрыт"
		}
	} else {
		step.State, step.Note = checkResponse(item.kind, step.Status, out)
	}
	mu.Lock()
	defer mu.Unlock()
	return out, append(steps[:len(steps):len(steps)], step), err
}

func discover(s Service, page response) []resource {
	var js, img string
	tok := html.NewTokenizer(bytes.NewReader(page.data))
	for {
		token := tok.Next()
		if token == html.ErrorToken || js != "" && img != "" {
			break
		}
		if token != html.StartTagToken && token != html.SelfClosingTagToken {
			continue
		}
		tag := tok.Token()
		if tag.Data != "script" && tag.Data != "img" && tag.Data != "link" && tag.Data != "meta" {
			continue
		}
		a := map[string]string{}
		for _, attr := range tag.Attr {
			a[attr.Key] = attr.Val
		}
		src := a["src"]
		kind := tag.Data
		if kind == "link" {
			src = a["href"]
			if a["as"] == "script" || a["rel"] == "modulepreload" {
				kind = "script"
			} else if a["as"] == "image" || strings.Contains(a["rel"], "icon") {
				kind = "img"
			}
		}
		if kind == "meta" && a["property"] == "og:image" {
			kind = "img"
			src = a["content"]
		}
		if src == "" {
			continue
		}
		u, err := page.url.Parse(src)
		if err != nil || !s.validURL(u) {
			continue
		}
		if kind == "script" && js == "" {
			js = u.String()
		}
		if kind == "img" && img == "" {
			img = u.String()
		}
	}
	items := []resource{{"JavaScript", js}}
	if s.ID == "youtube" && s.Allows("youtube.com") {
		// The bare domain is a separate TLS endpoint even if it redirects to www.
		items = append(items, resource{"Основной домен", "https://youtube.com/"})
	}
	if s.Image {
		items = append(items, resource{"Изображение", img})
	}
	if s.API != "" {
		items = append(items, resource{"API", s.API})
	}
	if s.Video != "" {
		items = append(items, resource{"Видео", s.Video})
	}
	return items
}

// Use only an ordinary public media URL supplied by the player. Never derive a
// signature or persist the temporary URL. A missing URL is inconclusive.
var mediaPattern = regexp.MustCompile(`"url"\s*:\s*("https://[^"]+\.googlevideo\.com/videoplayback[^"]*")`)

func extra(ctx context.Context, d Dial, s Service, item resource) Step {
	missing := Step{Label: item.kind, State: Partial, Note: "Ресурс не найден в открытой странице"}
	if item.address == "" {
		return missing
	}
	limit := 65536
	if item.kind == "Видео" {
		page, steps, _ := fetch(ctx, d, s, resource{"Страница видео", item.address}, 1024*1024, false)
		if steps[0].State != Pass {
			return steps[0]
		}
		// Lack of a public media URL is not a network failure. Only the
		// successfully fetched player page can produce this softer result.
		missing.State = Unverified
		missing.Note = "Страница видео открылась. Нет открытой ссылки для проверки потока."
		missing.Host = steps[0].Host
		missing.MS = steps[0].MS
		match := mediaPattern.FindSubmatch(page.data)
		if len(match) != 2 || json.Unmarshal(match[1], &item.address) != nil {
			return missing
		}
		u, err := url.Parse(item.address)
		if err != nil || !s.validURL(u) || !strings.HasSuffix(u.Hostname(), ".googlevideo.com") {
			return missing
		}
		limit = 16384
	}
	_, steps, _ := fetch(ctx, d, s, item, limit, false)
	step := steps[0]
	if item.kind == "Основной домен" {
		step.Host = "youtube.com"
	}
	return step
}

func Probe(ctx context.Context, spec Spec, d Dial, opts Options) Report {
	service, ok := spec.Resolve()
	r := Report{State: Pass, Mode: spec.Policy(), Name: service.Name}
	if !ok || !spec.Valid() {
		r.add(Step{Label: "Сервис", State: Partial, Note: "Обнови каталог проверок"})
		return r
	}
	if opts.Candidate && spec.Policy() == Required {
		opts.Full = true
	}
	if opts.Candidate && spec.Mode == Diagnostic {
		r.State = Skipped
		return r
	}
	start := time.Now()
	limit := 16384
	if opts.Full && spec.Service != "" {
		limit = 384 * 1024
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	page, steps, err := fetch(ctx, d, service, resource{"Страница", service.URL}, limit, opts.Full)
	r.Err = err
	r.Status = steps[len(steps)-1].Status
	for _, step := range steps {
		r.add(step)
	}
	if opts.Full && spec.Service != "" && r.State == Pass && r.Status != 200 {
		r.add(Step{Label: "Страница", State: Partial, Note: "Сервис не вернул полную страницу"})
	}
	if opts.Full && spec.Service != "" && page.url != nil && r.State == Pass && r.Status == 200 {
		items := discover(service, page)
		results := make([]Step, len(items))
		var wg sync.WaitGroup
		for i, v := range items {
			wg.Add(1)
			go func() { defer wg.Done(); results[i] = extra(ctx, d, service, v) }()
		}
		wg.Wait()
		for _, step := range results {
			r.add(step)
		}
	}
	if opts.Route != nil {
		r.SetRoutes(opts.Route)
	}
	r.MS = time.Since(start).Milliseconds()
	return r
}

// SetRoutes annotates the ordinary path separately from the pinned probe.
// For a candidate, the ordinary path is only known after selection commits.
func (r *Report) SetRoutes(route func(string) (core.Route, error)) {
	for i := range r.Steps {
		step := &r.Steps[i]
		if step.Host == "" {
			continue
		}
		if path, err := route(step.Host); err == nil {
			step.Route = string(path.Action)
			step.Profile = path.ProfileID
		}
	}
}
