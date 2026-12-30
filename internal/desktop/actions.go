package desktop

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hvpn/core"
	"hvpn/drivers/openvpn"
)

func (b *board) submit(d commandData, background bool) (object, string) {
	id := d.ProfileID
	p := b.pub.prefs.profile(id)
	switch d.Action {
	case "connect", "reconnect", "auth", "disconnect", "reconnect-profile", "ping-profile", "ping-config", "ping-server",
		"check-access", "check-access-all", "refresh-config", "refresh-profile":
		if p.ID == "" {
			return nil, "Профиль не найден."
		}
	case "save-source", "refresh-source", "ping-source":
		if id != "" || d.ConfigID == "" || len(d.ConfigID) > 100 || strings.Contains(d.ConfigID, ":") {
			return nil, "Укажи источник."
		}
	case "start-routing", "stop-routing", "refresh-geodata":
		id = ""
	default:
		return nil, "Неизвестная команда."
	}
	if len(d.Username) > 512 || len(d.Secret) > 2048 {
		return nil, "Слишком длинные данные авторизации."
	}
	for _, v := range []string{id, d.ConfigID, d.ServerID, d.CheckID, d.Username, d.Secret} {
		if strings.ContainsAny(v, "\x00\r\n") {
			return nil, "Некорректные данные."
		}
	}
	if (d.Action == "connect" || d.Action == "reconnect" || d.Action == "auth" || d.Action == "start-routing" || d.Action == "reconnect-profile") && b.problem != "" {
		return nil, b.problem
	}
	if d.Action == "connect" || d.Action == "reconnect" || d.Action == "auth" || d.Action == "reconnect-profile" {
		if d.Action == "reconnect" && p.Type != "subscription" {
			return nil, "Эта команда доступна только для подписок."
		}
		if id == core.General {
			return nil, "Для «Общего» включи маршрутизацию."
		}
		if p.Type == "openvpn" && d.Username != "" && d.Username != p.Username {
			pub, msg := b.manage(b.ctx, "username", object{"profileId": id, "username": d.Username})
			if msg != "" {
				return nil, msg
			}
			b.publish(pub)
			if b.problem != "" {
				return nil, b.problem
			}
		}
	}
	key := d.Action + ":" + id + ":" + d.ConfigID + ":" + d.ServerID + ":" + d.CheckID
	if _, busy := b.jobs[key]; busy {
		return nil, "Команда уже выполняется."
	}
	switch d.Action {
	case "disconnect", "stop-routing":
		for task, cancel := range b.jobs {
			if id == "" || strings.SplitN(task, ":", 3)[1] == id {
				cancel()
			}
		}
		if id == "" {
			clear(b.wanted)
			clear(b.retry)
			clear(b.retryDelay)
			clear(b.waitAuth)
			clear(b.conditions)
			b.resetNetworkRetry()
		} else {
			delete(b.wanted, id)
			delete(b.waitAuth, id)
			b.clearRetry(id)
			if len(b.wanted) == 0 {
				b.resetNetworkRetry()
				b.a.mu.Lock()
				b.a.rollback = nil
				b.a.mu.Unlock()
			}
		}
	case "start-routing":
		b.wanted[core.General] = true
	case "connect", "reconnect", "auth", "reconnect-profile":
		b.wanted[id] = true
		if !background {
			b.clearRetry(id)
		}
		delete(b.waitAuth, id)
	}
	ctx, cancel := context.WithCancel(b.ctx)
	b.jobs[key] = cancel
	now := milliseconds()
	op := object{"id": rand.Text(), "action": d.Action, "profileId": d.ProfileID, "status": "running", "queuedAt": now, "startedAt": now}
	if d.ConfigID != "" {
		op["configId"] = d.ConfigID
	}
	if d.ServerID != "" {
		op["serverId"] = d.ServerID
	}
	if d.CheckID != "" {
		op["checkId"] = d.CheckID
	}
	if !background || d.Action == "reconnect-profile" {
		b.ops = append(b.ops, op)
		if len(b.ops) > 30 {
			b.ops = b.ops[len(b.ops)-30:]
		}
	}
	go func() {
		defer cancel()
		result, msg := b.execute(ctx, d, p, background)
		b.mu.Lock()
		defer b.mu.Unlock()
		delete(b.jobs, key)
		end := milliseconds()
		op["status"], op["finishedAt"], op["durationMs"], op["result"] = "done", end, end-now, result
		if msg != "" {
			op["status"], op["error"] = "error", msg
			if background && d.Action != "reconnect-profile" && ctx.Err() == nil {
				b.ops = append(b.ops, op)
				if len(b.ops) > 30 {
					b.ops = b.ops[len(b.ops)-30:]
				}
			}
		}
	}()
	return op, ""
}

func (b *board) execute(ctx context.Context, d commandData, p profile, background bool) (object, string) {
	if ctx.Err() != nil {
		return nil, "Отменено."
	}
	switch d.Action {
	case "ping-source":
		return b.pingSource(ctx, d.ConfigID, d.ServerID)
	case "save-source", "refresh-source":
		pub, msg := b.manage(ctx, d.Action, object{"configId": d.ConfigID, "create": d.Create, "name": d.Name, "url": d.URL, "fingerprint": d.Fingerprint})
		if msg != "" {
			return nil, msg
		}
		b.mu.Lock()
		defer b.mu.Unlock()
		b.publish(pub)
		return pub.Result, b.problem
	case "refresh-geodata", "refresh-config", "refresh-profile":
		return b.refresh(ctx, d, p)
	case "ping-profile", "ping-server", "ping-config":
		if p.Type != "subscription" {
			return b.check(ctx, p, "", true)
		}
		return b.pingSubscription(ctx, p, d.ConfigID, d.ServerID, background && d.Action == "ping-profile")
	case "check-access", "check-access-all":
		return b.check(ctx, p, d.CheckID, false)
	}
	action := d.Action
	id := d.ProfileID
	switch action {
	case "stop-routing":
		action = "stop"
	case "start-routing":
		action = "tun-on"
	case "auth", "reconnect-profile":
		action = "connect"
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if ctx.Err() != nil {
		return nil, "Отменено."
	}
	if action == "disconnect" {
		b.remember(id, "disconnected")
	}
	if action == "stop" {
		for pid := range b.last {
			b.remember(pid, "routing_stopped")
		}
	}
	finish := make(chan error, 1)
	if action == "connect" {
		_, st := b.status(id)
		if st.SessionID != 0 {
			return object{"profileStatus": "on"}, ""
		}
	}
	opening := action == "connect" || action == "reconnect"
	var review accessReview
	var push openvpn.Push
	revision := b.pub.Revision
	var hold []string
	var automatic []profile
	if action == "tun-on" && !background {
		// Network recovery and Retry must respect manually stopped profiles.
		b.a.mu.Lock()
		fresh := b.a.tun == nil && b.a.rollback == nil
		b.a.mu.Unlock()
		if fresh {
			identity, online := b.sampleNetwork()
			b.reconcileNetwork(identity, online, true)
			for _, candidate := range b.pub.prefs.Profiles {
				pid := candidate.ID
				if candidate.AutoConnect && !b.pausedByNetwork(pid) && pid != core.General && !b.wanted[pid] && !b.waitAuth[pid] && !b.busy("disconnect", pid) {
					automatic = append(automatic, candidate)
					hold = append(hold, pid)
				}
			}
		}
	}
	if opening || action == "tun-on" {
		for pid := range b.wanted {
			if pid != core.General {
				hold = append(hold, pid)
			}
		}
		// A profile waiting for a new login still owns its destinations.
		for pid := range b.waitAuth {
			hold = append(hold, pid)
		}
	}
	s := b.a.handle(request{holdRoutes: hold, restore: d.restore || p.Type == "openvpn", verify: review.evaluate(p, false),
		push: &push, background: background, Version: apiVersion, Action: action, Profile: id, Login: d.Username, Pass: d.Secret, finished: finish})
	waiting := false
	if s.Notice != "" {
		b.a.mu.Lock()
		waiting = b.a.rollback != nil
		b.a.mu.Unlock()
	}
	if s.Notice == "" || waiting {
		for _, candidate := range automatic {
			b.wanted[candidate.ID] = true
			b.clearRetry(candidate.ID)
			if !waiting {
				b.startWanted(candidate, true)
			}
		}
	}
	if s.Notice != "" {
		if waiting && (opening || action == "tun-on") {
			return nil, s.Notice
		}
		if action == "tun-on" {
			delete(b.wanted, core.General)
			clear(b.conditions)
		}
		if opening && !b.activated() {
			delete(b.wanted, id)
			delete(b.waitAuth, id)
		}
		b.scheduleRetry(p, 20*time.Second)
		return nil, s.Notice
	}
	if (opening || action == "tun-on") && s.TUN != "" {
		// The shared capture stays requested until Stop, even if a single
		// profile started it or its next connection will need an OTP.
		b.wanted[core.General] = true
		b.resetNetworkRetry()
	}
	if (opening || action == "tun-on") && s.TUN != "" && !b.activated() {
		if savePrivate(b.dir, "activated.json", true) != nil {
			b.problem = "Не удалось сохранить разрешение автозапуска."
		}
	}
	if opening {
		b.mu.Unlock()
		err := <-finish
		b.mu.Lock()
		if ctx.Err() == nil && b.recordRejected(id, &review, nil, nil) {
			b.flush()
		}
		if err != nil && !errors.Is(err, core.ErrCleanup) {
			if ctx.Err() == nil {
				b.scheduleRetry(p, 30*time.Second)
				if errors.Is(err, core.ErrAccess) {
					b.retry[p.ID] = time.Now().Add(2 * time.Minute)
				}
			}
			if msg := uplinkMessage(err); msg != "" {
				return nil, msg
			}
			if errors.Is(err, core.ErrAuth) || errors.Is(err, core.ErrHostKey) || errors.Is(err, core.ErrSSH) || b.needsAuth(id) {
				delete(b.wanted, id)
				delete(b.waitAuth, id)
			}
			if errors.Is(err, context.Canceled) {
				return nil, "Подключение отменено."
			}
			if p.Type == "wireguard" && errors.Is(err, core.ErrOpen) {
				return nil, "WireGuard не подтвердил соединение. Проверь ключи, адрес роутера и входящий порт UDP."
			}
			if errors.Is(err, context.DeadlineExceeded) {
				if _, st := b.status(id); st.State == core.Failed && st.LastError == err.Error() {
					return nil, connectionProblem(st)
				}
			}
			return nil, describe(err.Error())
		}
		b.clearRetry(id)
		b.remember(id, action)
		live, st := b.status(id)
		if st.SessionID != 0 && ctx.Err() == nil {
			if p.Type == "subscription" && st.FirstReady {
				b.restored[id] = st.SessionID
				delete(b.measured, id)
			}
			b.publishAccess(id, review.selected(live, st))
		}
		result := object{"profileStatus": "on", "routingActive": true, "archived": st.Archive}
		if p.Type == "openvpn" {
			b.report(p, st.NodeID, push, revision)
			result["configId"] = st.NodeID
			result["tunnelConnected"] = true
			result["routingReady"] = true
		} else {
			result["selectedServerId"] = st.NodeID
		}
		if st.Measured {
			result["latencyMs"] = st.Latency.Milliseconds()
		}
		return result, ""
	}
	if action == "disconnect" {
		b.remember(id, "disconnected")
	}
	if action == "stop" {
		for pid := range b.last {
			b.remember(pid, "routing_stopped")
		}
	}
	return object{"routingActive": s.TUN != ""}, ""
}

// Installing or previewing the application must not acquire the network.
// Automatic startup is armed only by an explicit first use of the desktop TUN.
func (b *board) activated() bool {
	fi, err := os.Lstat(filepath.Join(b.dir, "activated.json"))
	return err == nil && fi.Mode().IsRegular()
}

func (b *board) refresh(ctx context.Context, d commandData, p profile) (object, string) {
	count, servers := 0, 0
	problem := ""
	var info object
	update := func(op, cid string) {
		if ctx.Err() != nil {
			return
		}
		pub, msg := b.manage(ctx, op, object{"profileId": p.ID, "configId": cid})
		b.mu.Lock()
		defer b.mu.Unlock()
		if msg != "" {
			problem = msg
			if op == "geo" {
				if latest, err := b.manage(ctx, "read", nil); err == "" {
					b.pub.Geo = latest.Geo
				}
			}
			return
		}
		if ctx.Err() != nil {
			return
		}
		if op == "geo" {
			// A concurrent subscription commit can advance the revision during download.
			if pub.Revision < b.pub.Revision {
				geo, result := pub.Geo, pub.Result
				pub = b.pub
				pub.Geo, pub.Result = geo, result
			}
		}
		b.publish(pub)
		if b.problem != "" {
			problem = b.problem
		}
		info = pub.Result
		count++
		if n, ok := info["serverCount"].(float64); ok {
			servers += int(n)
		}
	}
	if d.Action == "refresh-geodata" {
		update("geo", "")
		return info, problem
	}
	for _, c := range p.Configs {
		if d.ConfigID != "" && d.ConfigID != c.ID || d.ConfigID == "" && !c.Enabled || c.Kind != "url" {
			continue
		}
		if d.refreshIDs == nil || d.refreshIDs[c.ID] {
			update("refresh", c.ID)
		}
	}
	if count == 0 && problem == "" {
		problem = "Нет подписок для обновления."
	}
	return object{"configCount": count, "serverCount": servers}, problem
}

// Import only the first PUSH for a given bundle. User edits to the routing
// table survive subsequent reconnects, and each profile keeps its own report.
func (b *board) report(p profile, cid string, push openvpn.Push, revision int) {
	for _, c := range p.Configs {
		if c.ID != cid {
			continue
		}
		incoming := object{"routeCidrs": push.Routes, "dnsServers": push.Servers, "dnsDomains": push.Domains}
		effective := object{}
		for key, val := range incoming {
			values := []string{}
			seen := map[string]bool{}
			add := func(v string) {
				if !seen[v] {
					values = append(values, v)
					seen[v] = true
				}
			}
			if fromFile, ok := c.OpenVPNRoutes[key].([]any); ok {
				for _, v := range fromFile {
					if s, ok := v.(string); ok {
						add(s)
					}
				}
			}
			for _, v := range val.([]string) {
				add(v)
			}
			effective[key] = values
		}
		report := object{"configId": cid, "fromConfig": c.OpenVPNRoutes, "effective": effective, "dnsReady": len(effective["dnsServers"].([]string)) > 0}
		b.reports[p.ID] = report
		if !push.Received {
			return
		}
		report["fromServer"], report["receivedAt"] = incoming, milliseconds()
		if c.OpenVPNRulesImported {
			return
		}
		data := object{"profileId": p.ID, "configId": cid, "revision": revision, "metadata": object{
			"route_cidrs": append([]string{}, push.Routes...), "dns_servers": append([]string{}, push.Servers...), "dns_domains": append([]string{}, push.Domains...)}}
		pub, msg := b.manage(b.ctx, "routes", data)
		if msg != "" {
			report["error"] = msg
			return
		}
		b.publish(pub)
		return
	}
}
