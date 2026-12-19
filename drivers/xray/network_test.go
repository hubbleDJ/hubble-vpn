package xray

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

func TestPhysicalBinding(t *testing.T) {
	out := sample()
	before := bytes.Clone(out[0])
	if _, err := configured(out, 1080, rand.Text(), rand.Text(), "auto", func() (string, []string) { return "", nil }); err == nil {
		t.Fatal("no physical uplink")
	}
	data, err := configured(out, 1080, rand.Text(), rand.Text(), "ipv4", func() (string, []string) { return "en0", []string{"192.0.2.1"} })
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Inbounds  []struct{ Settings struct{ UDP bool } }
		Outbounds []struct {
			StreamSettings struct{ Sockopt struct{ Interface string } }
		}
	}
	if json.Unmarshal(data, &cfg) != nil || len(cfg.Outbounds) != 2 || !cfg.Inbounds[0].Settings.UDP || !bytes.Equal(before, out[0]) {
		t.Fatal("mutated source or invalid config")
	}
	for _, o := range cfg.Outbounds {
		if o.StreamSettings.Sockopt.Interface != "en0" {
			t.Fatal("recursive dial")
		}
	}
	// Optional offline parser check. This mode does not start any listeners.
	if bin := os.Getenv("HVPN_XRAY_CONFIG_TEST"); bin != "" {
		cmd := exec.Command(bin, "run", "-test", "-config", "stdin:")
		cmd.Stdin = bytes.NewReader(data)
		if e := cmd.Run(); e != nil {
			t.Fatal("Xray rejected synthetic configuration", e)
		}
	}
}
