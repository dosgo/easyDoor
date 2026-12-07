package app

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
)

//go:embed index.html
var indexHTML string

var indexPage = template.Must(template.New("index").Parse(indexHTML))

type admin struct {
	ctx   context.Context
	path  string
	host  string
	token string
	start func(context.Context, nodeConfig) (*runningNode, error)

	mu         sync.Mutex
	config     nodeConfig
	active     nodeConfig
	configured bool
	pending    bool
	node       *runningNode
	problem    string
}

func newAdmin(ctx context.Context, path, host string, start func(context.Context, nodeConfig) (*runningNode, error)) *admin {
	a := &admin{ctx: ctx, path: path, host: host, token: rand.Text(), start: start}
	cfg, err := loadConfig(path)
	a.config = cfg
	switch {
	case err == nil:
		a.configured = true
		a.startSaved()
	case !errors.Is(err, os.ErrNotExist):
		a.problem = "读取配置失败，请检查配置文件或重新保存。"
		log.Printf("[web] read configuration: %v", err)
	}
	return a
}

func (a *admin) startSaved() {
	node, err := a.start(a.ctx, a.config)
	if err != nil {
		a.problem = err.Error()
		return
	}
	a.node = node
	a.active = a.config
	a.problem = ""
}

func (a *admin) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", a.index)
	mux.HandleFunc("POST /config", a.updateConfig)
	mux.HandleFunc("GET /api/status", a.status)
	_, port, _ := net.SplitHostPort(a.host)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Host != a.host && r.Host != net.JoinHostPort("localhost", port) {
			http.Error(w, "Invalid Host", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func (a *admin) index(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.render(w, http.StatusOK, a.config, "", r.URL.Query().Get("saved") == "1")
}

func (a *admin) render(w http.ResponseWriter, status int, cfg nodeConfig, message string, saved bool) {
	var sharedURL string
	if cfg.OSS.PutURL == cfg.OSS.GetURL {
		sharedURL = cfg.OSS.PutURL
		cfg.OSS.PutURL, cfg.OSS.GetURL = "", ""
	}
	cfg.Key, cfg.OSS.AccessKey, cfg.OSS.SecretKey, cfg.OSS.Token = "", "", "", ""
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := indexPage.Execute(w, struct {
		Config     nodeConfig
		CSRF       string
		Message    string
		Saved      bool
		Configured bool
		Pending    bool
		HasKey     bool
		SharedURL  string
	}{cfg, a.token, message, saved, a.configured, a.pending, a.config.Key != "", sharedURL}); err != nil {
		log.Printf("[web] render: %v", err)
	}
}

func (a *admin) updateConfig(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "表单无效", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(a.token)) != 1 {
		http.Error(w, "请刷新页面后再保存", http.StatusForbidden)
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cfg := a.config
	value := r.PostForm.Get
	cfg.Mode = value("mode")
	cfg.STUN = strings.TrimSpace(value("stun"))
	cfg.OSS.Endpoint = strings.TrimSpace(value("endpoint"))
	cfg.OSS.Bucket = strings.TrimSpace(value("bucket"))
	cfg.OSS.Region = strings.TrimSpace(value("region"))
	cfg.OSS.PutURL = strings.TrimSpace(value("put_url"))
	cfg.OSS.GetURL = strings.TrimSpace(value("get_url"))
	sharedURL := strings.TrimSpace(value("http_url"))
	if cfg.OSS.PutURL == "" {
		cfg.OSS.PutURL = sharedURL
	}
	if cfg.OSS.GetURL == "" {
		cfg.OSS.GetURL = sharedURL
	}
	if value("clear_cloud_secrets") == "on" {
		cfg.OSS.AccessKey, cfg.OSS.SecretKey, cfg.OSS.Token = "", "", ""
	}
	for field, dest := range map[string]*string{
		"key": &cfg.Key, "access_key": &cfg.OSS.AccessKey,
		"secret_key": &cfg.OSS.SecretKey, "token": &cfg.OSS.Token,
	} {
		if s := value(field); s != "" {
			*dest = s
		}
	}
	port, portErr := strconv.Atoi(value("port"))
	socks, socksErr := strconv.Atoi(value("socks_port"))
	if portErr != nil || socksErr != nil {
		a.render(w, http.StatusBadRequest, cfg, "端口必须是整数。", false)
		return
	}
	cfg.Port, cfg.SOCKSPort = port, socks
	if _, err := cfg.validate(); err != nil {
		a.render(w, http.StatusBadRequest, cfg, err.Error(), false)
		return
	}
	if err := saveConfig(a.path, cfg); err != nil {
		log.Printf("[web] save configuration: %v", err)
		a.render(w, http.StatusInternalServerError, cfg, "无法写入配置文件，请检查目录权限。", false)
		return
	}
	a.pending = a.node != nil && a.active != cfg
	a.config = cfg
	a.configured = true
	if a.node == nil {
		a.startSaved()
	}
	http.Redirect(w, r, "/?saved=1", http.StatusSeeOther)
}

type webPeer struct {
	ID     string `json:"id"`
	VIP    string `json:"vip"`
	Remote string `json:"remote"`
}

func (a *admin) status(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	state := struct {
		Configured bool         `json:"configured"`
		Running    bool         `json:"running"`
		Pending    bool         `json:"pending_restart"`
		Error      string       `json:"error,omitempty"`
		Mode       string       `json:"mode,omitempty"`
		NodeID     string       `json:"node_id,omitempty"`
		VIP        string       `json:"vip,omitempty"`
		UDP        string       `json:"udp,omitempty"`
		SOCKS      string       `json:"socks,omitempty"`
		Check      *signalCheck `json:"signaling_check,omitempty"`
		Peers      []webPeer    `json:"peers"`
	}{
		Configured: a.configured, Running: a.node != nil,
		Pending: a.pending, Error: a.problem, Peers: []webPeer{},
	}
	if n := a.node; n != nil {
		state.Mode, state.SOCKS = n.mode, n.socks
		state.NodeID, state.VIP = n.tunnel.NodeID, n.tunnel.VIP.String()
		state.UDP = n.tunnel.UDPConn.LocalAddr().String()
		for _, p := range n.tunnel.ListPeers() {
			state.Peers = append(state.Peers, webPeer{p.PeerID, p.VIP, p.Addr})
		}
		n.mu.RLock()
		state.Check = n.check
		n.mu.RUnlock()
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(state); err != nil {
		log.Printf("[web] write status: %v", err)
	}
}
