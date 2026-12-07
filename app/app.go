package app

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"easyvpn/identity"
	"easyvpn/signaling"
	"easyvpn/tunnel"
)

// Run serves the local management page and starts the node when configured.
func Run(ctx context.Context, configPath string, webPort int) error {
	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", webPort))
	if err != nil {
		return err
	}
	admin := newAdmin(ctx, configPath, listener.Addr().String(), startNode)
	server := &http.Server{
		Handler: admin.routes(), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdown)
	}()
	log.Printf("[easyDoor] management: http://%s", listener.Addr())
	err = server.Serve(listener)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

type runningNode struct {
	tunnel *tunnel.TunnelNode
	mode   string
	socks  string
	mu     sync.RWMutex
	check  *signalCheck
}

type signalCheck struct {
	Time time.Time `json:"time"`
	OK   bool      `json:"ok"`
}

func startNode(parent context.Context, cfg nodeConfig) (*runningNode, error) {
	mode, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	started := false
	defer func() {
		if !started {
			cancel()
		}
	}()
	km := identity.DeriveKeyMaterial(cfg.Key)
	nodeID := identity.RandomNodeID()
	vip := identity.VirtualIPForNode(nodeID)

	tun, err := tunnel.NewTunnelNode(nodeID, vip, km.RoomHex, cfg.Port)
	if err != nil {
		return nil, fmt.Errorf("打开 UDP 端口失败: %w", err)
	}
	if err := tun.StartListener(ctx); err != nil {
		_ = tun.UDPConn.Close()
		return nil, fmt.Errorf("启动 QUIC 失败: %w", err)
	}

	var signalers []signaling.Signaler
	if mode == "oss" || mode == "both" {
		signalers = append(signalers, signaling.NewOSSSignaler(cfg.OSS, km))
	}
	if mode == "libp2p" || mode == "both" {
		lpPort := 0
		if cfg.Port > 0 {
			lpPort = cfg.Port + 1
		}
		lpEx, err := signaling.NewSimpleLibp2pExchange(ctx, km, lpPort)
		if err != nil {
			return nil, fmt.Errorf("启动 libp2p 失败: %w", err)
		}
		signalers = append(signalers, lpEx)
	}
	go func() {
		<-ctx.Done()
		for _, s := range signalers {
			_ = s.Close()
		}
	}()

	if err := tun.StartLocalSOCKS5(ctx, cfg.SOCKSPort); err != nil {
		return nil, fmt.Errorf("启动 SOCKS5 失败: %w", err)
	}
	node := &runningNode{tunnel: tun, mode: mode}
	if cfg.SOCKSPort > 0 {
		node.socks = fmt.Sprintf("127.0.0.1:%d", cfg.SOCKSPort)
	}
	servers := strings.FieldsFunc(cfg.STUN, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
	log.Printf("[easyDoor] node_id=%s vip=%s room=%s udp_addr=%s socks_port=%d mode=%s",
		nodeID, vip.String(), km.RoomHex, tun.UDPConn.LocalAddr().String(), cfg.SOCKSPort, mode)

	publishAndPunch := func() {
		cCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		cands := tunnel.CollectCandidateAddrs(cCtx, tun.UDPConn, servers)
		cancel()

		card := signaling.PeerCard{
			NodeID:    nodeID,
			VirtualIP: vip.String(),
			Addrs:     cands,
			UpdatedAt: time.Now().Unix(),
		}

		ok := true
		for _, s := range signalers {
			if err := s.Publish(ctx, card); err != nil {
				ok = false
			}
			peers, err := s.FetchPeers(ctx, nodeID)
			if err != nil {
				ok = false
				continue
			}
			for _, p := range peers {
				if tun.GetLink(p.NodeID) == nil {
					log.Printf("[DISCOVER] peer=%s vip=%s addrs=%v", p.NodeID, p.VirtualIP, p.Addrs)
					go tun.PunchAndDial(ctx, p)
				}
			}
		}
		node.mu.Lock()
		node.check = &signalCheck{Time: time.Now(), OK: ok}
		node.mu.Unlock()
	}

	go func() {
		publishAndPunch()
		ticker := time.NewTicker(4 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				publishAndPunch()
			}
		}
	}()

	go func() {
		scanner := bufio.NewScanner(os.Stdin)
		var seq uint32
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			switch line {
			case "/peers":
				for _, l := range tun.ListPeers() {
					fmt.Printf("  peer=%s vip=%s remote=%s", l.PeerID, l.VIP, l.Addr)
				}
			case "/ping":
				seq++
				tun.PingAll(seq)
			default:
				tun.BroadcastMessage(line)
			}
		}
	}()

	started = true
	return node, nil
}

func resolveMode(mode string, oss signaling.OSSConfig) (string, error) {
	if mode == "auto" {
		mode = "libp2p"
		if oss.Endpoint != "" || oss.Bucket != "" || oss.AccessKey != "" ||
			oss.SecretKey != "" || oss.PutURL != "" || oss.GetURL != "" || oss.Token != "" {
			mode = "oss"
		}
	}

	switch mode {
	case "libp2p":
		return mode, nil
	case "oss", "both":
		hasCustomURLs := oss.PutURL != "" && oss.GetURL != ""
		hasS3 := oss.Bucket != "" && oss.AccessKey != "" && oss.SecretKey != ""
		if !hasCustomURLs && !hasS3 {
			return "", fmt.Errorf("模式 %s 需要填写 HTTP 地址，或提供存储桶、Access Key 和 Secret Key", mode)
		}
		if !hasCustomURLs && oss.Endpoint == "" {
			if err := oss.ValidateCOS(); err != nil {
				return "", err
			}
		}
		return mode, nil
	default:
		return "", fmt.Errorf("invalid -mode %q: expected auto, oss, libp2p or both", mode)
	}
}
