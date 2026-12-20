package links

import (
	"encoding/json"
	"hvpn/core"
	"io"
	"strings"
)

// Private pipe only. Never send this response to the UI. A separate Report
// contains the only information needed by the preview.
func ImportPipe(in io.Reader, out io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(in, (2<<20)+1))
	if err != nil {
		return err
	}
	if strings.HasPrefix(string(raw), "vpn://") && !strings.ContainsAny(strings.TrimSpace(string(raw)), "\r\n") {
		if cfg, e := WireGuardLink(string(raw)); e == nil {
			return json.NewEncoder(out).Encode(map[string]string{"WireGuard": cfg})
		}
	}
	entries, report, err := Parse(string(raw))
	if err != nil && report.Total == 0 {
		return err
	}
	return json.NewEncoder(out).Encode(struct {
		Items    []Entry
		Report   Report
		Registry []core.Capability
	}{entries, report, core.Capabilities()})
}
