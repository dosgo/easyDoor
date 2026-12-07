package app

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"easyvpn/signaling"
	"easyvpn/tunnel"
)

func TestResolveMode(t *testing.T) {
	custom := signaling.OSSConfig{PutURL: "http://localhost/slot", GetURL: "http://localhost/slot"}
	s3 := signaling.OSSConfig{Endpoint: "http://localhost", Bucket: "bucket", AccessKey: "test", SecretKey: "test"}
	for _, tc := range []struct {
		name string
		mode string
		oss  signaling.OSSConfig
		want string
	}{
		{"no cloud", "auto", signaling.OSSConfig{Region: "ap-guangzhou"}, "libp2p"},
		{"custom URLs", "auto", custom, "oss"},
		{"S3 configured", "auto", s3, "oss"},
		{"COS without endpoint", "auto", signaling.OSSConfig{Bucket: "bucket-1234567890", AccessKey: "test", SecretKey: "test"}, "oss"},
		{"explicit libp2p", "libp2p", custom, "libp2p"},
		{"explicit both", "both", custom, "both"},
		{"partial cloud config", "auto", signaling.OSSConfig{PutURL: custom.PutURL}, ""},
		{"explicit OSS without cloud", "oss", signaling.OSSConfig{}, ""},
		{"unknown mode", "unknown", custom, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := resolveMode(tc.mode, tc.oss)
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("resolveMode() = %q, %v; want mode %q", got, err, tc.want)
			}
		})
	}
}

func TestWebConfigLifecycle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "easyvpn.json")
	host := "127.0.0.1:8080"
	var starts []nodeConfig
	start := func(_ context.Context, cfg nodeConfig) (*runningNode, error) {
		starts = append(starts, cfg)
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { _ = conn.Close() })
		return &runningNode{
			mode: "libp2p",
			tunnel: &tunnel.TunnelNode{
				NodeID: "test-node", VIP: net.IPv4(10, 66, 0, 1), UDPConn: conn,
			},
		}, nil
	}
	a := newAdmin(context.Background(), path, host, start)
	handler := a.routes()
	request := func(method, target string, form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://"+host+target, strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	checkStatus := func(running, pending bool) {
		t.Helper()
		w := request("GET", "/api/status", nil)
		var state struct {
			Running bool   `json:"running"`
			Pending bool   `json:"pending_restart"`
			Mode    string `json:"mode"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &state); err != nil {
			t.Fatal(err)
		}
		if state.Running != running || state.Pending != pending || (running && state.Mode != "libp2p") {
			t.Fatalf("unexpected status: %s", w.Body.String())
		}
	}
	checkStatus(false, false)
	form := url.Values{"mode": {"auto"}, "key": {"test-web-secret"}, "port": {"0"}, "socks_port": {"0"}}
	if w := request("POST", "/config", form); w.Code != http.StatusForbidden {
		t.Fatalf("POST without CSRF token returned %d", w.Code)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("unexpected config file before saving: %v", err)
	}
	form.Set("csrf", a.token)
	if w := request("POST", "/config", form); w.Code != http.StatusSeeOther {
		t.Fatalf("first save returned %d: %s", w.Code, w.Body.String())
	}
	checkStatus(true, false)
	for _, target := range []string{"/", "/api/status"} {
		if w := request("GET", target, nil); w.Code != http.StatusOK || strings.Contains(w.Body.String(), "test-web-secret") {
			t.Fatalf("unexpected response from %s: status %d", target, w.Code)
		}
	}
	form.Set("key", "")
	form.Set("port", "4242")
	form.Set("http_url", "https://example.com/{key}")
	if w := request("POST", "/config", form); w.Code != http.StatusSeeOther {
		t.Fatalf("second save returned %d: %s", w.Code, w.Body.String())
	}
	checkStatus(true, true)
	if len(starts) != 1 {
		t.Fatalf("node unexpectedly restarted: %d starts", len(starts))
	}
	a = newAdmin(context.Background(), path, host, start)
	handler = a.routes()
	checkStatus(true, false)
	if len(starts) != 2 || starts[1].Port != 4242 || starts[1].Key != "test-web-secret" {
		t.Fatal("restart did not load the saved port and key")
	}
	if oss := starts[1].OSS; oss.PutURL != form.Get("http_url") || oss.GetURL != oss.PutURL {
		t.Fatalf("shared HTTP URL did not apply to both methods: %+v", oss)
	}
	if w := request("GET", "/", nil); !strings.Contains(w.Body.String(), `name="http_url" value="https://example.com/{key}"`) {
		t.Fatal("shared HTTP URL did not render in the form")
	}
}
