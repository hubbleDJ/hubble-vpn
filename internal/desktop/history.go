package desktop

import (
	"encoding/json"
	"hvpn/core"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

type journal struct {
	Next                   int64
	Switches, Measurements []object
	failed                 bool
}

func (j *journal) load(dir string) {
	path := filepath.Join(dir, "desktop-history.json")
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() && fi.Size() < 12<<20 {
		if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, j) != nil {
			*j = journal{failed: true}
		}
	}
}
func (j *journal) add(row object, measurement bool) {
	j.Next++
	row["seq"] = float64(j.Next)
	row["at"] = milliseconds()
	items, limit := &j.Switches, 1000
	if measurement {
		items, limit = &j.Measurements, 10000
	}
	*items = append(*items, row)
	if len(*items) > limit {
		*items = (*items)[len(*items)-limit:]
	}
}
func (j *journal) page(q url.Values) snapshot {
	rows := j.Switches
	if q.Get("kind") == "measurements" {
		rows = j.Measurements
	}
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit < 1 || limit > 100 {
		limit = 100
	}
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	pid := q.Get("profileId")
	items := []object{}
	var next any
	for i := len(rows) - 1; i >= 0; i-- {
		r := rows[i]
		seq, _ := r["seq"].(float64)
		if (pid != "" && r["profileId"] != pid) || (before > 0 && int64(seq) >= before) {
			continue
		}
		if len(items) == limit {
			next = items[limit-1]["seq"]
			break
		}
		items = append(items, r)
	}
	return panelReply(200, object{"items": items, "nextBefore": next, "writeFailed": j.failed})
}
func (b *board) flush() { b.log.failed = savePrivate(b.dir, "desktop-history.json", b.log) != nil }

// An attempt is not a session change. Do not update the last successful
// server, the cooldown, traffic counters or access checks for the live session.
func (b *board) recordRejected(id string, review *accessReview, current *serverSample, batch []serverSample) bool {
	added := false
	for _, failure := range review.rejected {
		n := failure.node
		row := object{
			"profileId": id, "attemptedServerId": n.ID, "attemptedPriority": n.Priority,
			"attemptedArchived": n.Archive, "error": describe(failure.err.Error()),
		}
		if current == nil {
			row["trigger"] = "candidate_failed"
		} else {
			row["trigger"] = "switch_failed"
			row["oldServerId"], row["oldPriority"], row["oldArchived"] = current.ID, current.Priority, current.archive
			if !current.failed {
				row["oldLatencyMs"] = current.ms
			}
			for _, next := range batch {
				if next.ID == n.ID {
					row["attemptedLatencyMs"] = next.ms
					break
				}
			}
		}
		if failure.err == core.ErrAccess {
			row["siteErrors"] = siteErrors(review.results[n.ID])
		}
		b.log.add(row, false)
		added = true
	}
	return added
}

// Use the same safe diagnostic for a manual or periodic check on the live node.
func (b *board) recordActiveFailure(p profile, st core.Status, results []siteResult) {
	if p.Type != "subscription" {
		return
	}
	if failures := siteErrors(results); len(failures) != 0 {
		b.log.add(object{"trigger": "access_failed", "profileId": p.ID, "oldServerId": st.NodeID,
			"oldArchived": st.Archive, "siteErrors": failures}, false)
		b.flush()
	}
}

func choiceReason(st core.Status, cfg settings) string {
	if !st.Measured {
		return "connect"
	}
	prefix := ""
	if st.Archive {
		prefix = "archive_"
	}
	if st.Latency.Milliseconds() > int64(cfg.SwitchThresholdMs) {
		return prefix + "available_above_threshold"
	}
	return prefix + "within_threshold"
}

func (b *board) withProbe(st core.Status) core.Status {
	v := b.probes[st.ProfileID+":"+st.NodeID]
	if fresh(v) {
		ms, ok := v["latency"].(int64)
		st.Measured = ok && v["status"] == "done"
		st.Latency = time.Duration(ms) * time.Millisecond
	}
	return st
}

func (b *board) remember(id, reason string) {
	k, st := b.status(id)
	if k == nil {
		return
	}
	old := b.last[id]
	if st.SessionID == old.SessionID {
		b.last[id] = st
		return
	}
	b.clearRetry(id)
	if st.SessionID == 0 {
		b.forgetExit(id)
	} else if x := b.exits[id]; x != nil {
		x.selectNode(st, time.Now())
	}
	delete(b.latency, id)
	delete(b.restored, id)
	for _, x := range b.pub.prefs.profile(id).AccessChecks {
		delete(b.access, id+":"+x.ID)
	}
	if old.SessionID != 0 {
		b.traffic[id] = object{"receivedBytes": old.Received, "sentBytes": old.Sent, "connectedAt": old.ConnectedAt.UnixMilli(), "disconnectedAt": milliseconds()}
	}
	b.last[id] = st
	p := b.pub.prefs.profile(id)
	if st.SessionID != 0 {
		delete(b.measured, id)
		hints := b.a.data.LastSuccessful()
		for pid, node := range k.LastSuccessful() {
			hints[pid] = node
		}
		saved := object{}
		for pid, node := range hints {
			key := "serverId"
			if b.pub.prefs.profile(pid).Type == "openvpn" {
				key = "configId"
			}
			saved[pid] = object{key: node}
		}
		if savePrivate(b.dir, "last_connections.json", object{"version": 1, "profiles": saved}) != nil {
			b.problem = "Не удалось сохранить последний выбор сервера."
		}
	}
	if p.Type != "subscription" {
		return
	}
	old = b.withProbe(old)
	if st.SessionID != 0 {
		key := id + ":" + st.NodeID
		if st.Measured {
			now := milliseconds()
			b.probes[key] = object{"status": "done", "latency": st.Latency.Milliseconds(), "checkedAt": now, "validUntil": now + int64(max(180, b.pub.prefs.Settings.PingIntervalSeconds*3))*1000}
		} else if reason == "auto" || reason == "engine_lost" {
			st = b.withProbe(st)
		} else {
			delete(b.probes, key)
		}
	}
	row := object{"profileId": id, "oldServerId": old.NodeID, "newServerId": st.NodeID, "oldArchived": old.Archive, "newArchived": st.Archive, "reason": reason}
	if old.Measured {
		row["oldLatencyMs"] = old.Latency.Milliseconds()
	}
	if st.Measured {
		row["newLatencyMs"] = st.Latency.Milliseconds()
	}
	if st.SessionID != 0 {
		row["reason"] = choiceReason(st, b.pub.prefs.Settings)
		switch {
		case st.Archive && !old.Archive:
			row["trigger"] = "archive_fallback"
		case !st.Archive && old.Archive:
			row["trigger"] = "archive_return"
		case old.SessionID == 0:
			row["trigger"] = "initial_selection"
		default:
			row["trigger"] = "better_candidate"
		}
	}
	for _, n := range p.nodes("", "") {
		if n.ID == old.NodeID {
			row["oldPriority"] = n.Priority
		}
		if n.ID == st.NodeID {
			row["newPriority"] = n.Priority
		}
	}
	b.log.add(row, false)
	b.flush()
}
