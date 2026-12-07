package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"easyvpn/signaling"

	"github.com/quic-go/quic-go"
)

const (
	FramePing uint8 = 1
	FramePong uint8 = 2
	FrameMsg  uint8 = 3
	FramePKT  uint8 = 4
)

type PeerLink struct {
	PeerID string
	VIP    string
	Addr   string
	Conn   *quic.Conn
	Stream *quic.Stream
}

type TunnelNode struct {
	NodeID    string
	VIP       net.IP
	RoomHex   string
	UDPConn   *net.UDPConn
	OnPacket  func(fromVIP string, raw []byte)
	OnMessage func(fromVIP string, text string)

	mu    sync.RWMutex
	links map[string]*PeerLink
}

func NewTunnelNode(nodeID string, vip net.IP, roomHex string, listenPort int) (*TunnelNode, error) {
	laddr, err := net.ResolveUDPAddr("udp", fmt.Sprintf(":%d", listenPort))
	if err != nil {
		return nil, err
	}
	uconn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return nil, err
	}
	return &TunnelNode{
		NodeID:  nodeID,
		VIP:     vip,
		RoomHex: roomHex,
		UDPConn: uconn,
		links:   make(map[string]*PeerLink),
	}, nil
}

func (t *TunnelNode) StartListener(ctx context.Context) error {
	tlsConf, err := generateCertConfig()
	if err != nil {
		return err
	}
	tlsConf.NextProtos = []string{"easyvpn-quic-v1"}

	quicConf := &quic.Config{
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 10 * time.Second,
	}

	listener, err := quic.Listen(t.UDPConn, tlsConf, quicConf)
	if err != nil {
		return err
	}

	go func() {
		<-ctx.Done()
		_ = listener.Close()
		_ = t.UDPConn.Close()
	}()

	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go t.handleIncomingConn(ctx, conn)
		}
	}()

	return nil
}

func (t *TunnelNode) PunchAndDial(ctx context.Context, peer signaling.PeerCard) {
	if peer.NodeID == "" || peer.NodeID == t.NodeID {
		return
	}
	if t.GetLink(peer.NodeID) != nil {
		return
	}

	punchMsg := []byte(fmt.Sprintf("EVPN-PUNCH|%s|%s", t.NodeID, t.RoomHex))

	for round := 0; round < 6; round++ {
		select {
		case <-ctx.Done():
			return
		default:
		}
		for _, cand := range peer.Addrs {
			raddr, err := net.ResolveUDPAddr("udp", cand)
			if err != nil || raddr.IP == nil {
				continue
			}
			_ = t.UDPConn.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = t.UDPConn.WriteToUDP(punchMsg, raddr)
		}
		time.Sleep(150 * time.Millisecond)
	}

	clientTLS := &tls.Config{
		InsecureSkipVerify: true,
		NextProtos:         []string{"easyvpn-quic-v1"},
	}
	quicConf := &quic.Config{
		MaxIdleTimeout:  30 * time.Second,
		KeepAlivePeriod: 10 * time.Second,
	}

	dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	for _, cand := range peer.Addrs {
		if t.GetLink(peer.NodeID) != nil {
			return
		}
		go func(target string) {
			conn, err := quic.DialAddr(dialCtx, target, clientTLS, quicConf)
			if err != nil {
				return
			}
			stream, err := conn.OpenStreamSync(dialCtx)
			if err != nil {
				_ = conn.CloseWithError(1, "open stream failed")
				return
			}
			hello := fmt.Sprintf("%s|%s", t.NodeID, t.VIP.String())
			if err := writeFrame(stream, FrameMsg, []byte("HELLO:"+hello)); err != nil {
				_ = conn.CloseWithError(1, "hello failed")
				return
			}
			t.registerLink(peer.NodeID, peer.VirtualIP, target, conn, stream)
			go t.readStreamLoop(ctx, peer.NodeID, peer.VirtualIP, stream)
		}(cand)
	}
}

func (t *TunnelNode) handleIncomingConn(ctx context.Context, conn *quic.Conn) {
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		_ = conn.CloseWithError(1, "accept stream failed")
		return
	}
	typ, payload, err := readFrame(stream)
	if err != nil {
		_ = conn.CloseWithError(1, "read hello failed")
		return
	}
	peerID := conn.RemoteAddr().String()
	peerVIP := "unknown"
	if typ == FrameMsg && len(payload) > 6 && string(payload[:6]) == "HELLO:" {
		parts := strings.SplitN(string(payload[6:]), "|", 2)
		if len(parts) == 2 && parts[0] != "" {
			peerID = parts[0]
			peerVIP = parts[1]
		}
	}
	t.registerLink(peerID, peerVIP, conn.RemoteAddr().String(), conn, stream)
	go t.readStreamLoop(ctx, peerID, peerVIP, stream)

	for {
		extra, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go t.HandleProxyStream(ctx, extra)
	}
}

func (t *TunnelNode) readStreamLoop(ctx context.Context, peerID, peerVIP string, stream *quic.Stream) {
	defer func() {
		t.removeLink(peerID)
		_ = stream.Close()
	}()

	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		typ, payload, err := readFrame(stream)
		if err != nil {
			return
		}
		switch typ {
		case FramePing:
			_ = writeFrame(stream, FramePong, payload)
		case FramePong:
			log.Printf("[PONG] from peer=%s vip=%s seq=%d", peerID, peerVIP, bytesToUint32(payload))
		case FrameMsg:
			text := string(payload)
			if t.OnMessage != nil {
				t.OnMessage(peerVIP, text)
			} else {
				log.Printf("[MSG] from vip=%s: %s", peerVIP, text)
			}
		case FramePKT:
			if t.OnPacket != nil {
				t.OnPacket(peerVIP, payload)
			}
		}
	}
}

func (t *TunnelNode) SendMessage(peerID, text string) error {
	lk := t.GetLink(peerID)
	if lk == nil {
		return fmt.Errorf("no active link to %s", peerID)
	}
	return writeFrame(lk.Stream, FrameMsg, []byte(text))
}

func (t *TunnelNode) BroadcastMessage(text string) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, lk := range t.links {
		_ = writeFrame(lk.Stream, FrameMsg, []byte(text))
	}
}

func (t *TunnelNode) PingAll(seq uint32) {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], seq)
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, lk := range t.links {
		_ = writeFrame(lk.Stream, FramePing, payload[:])
	}
}

func bytesToUint32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b[:4])
}

func (t *TunnelNode) registerLink(peerID, vip, addr string, conn *quic.Conn, stream *quic.Stream) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if old, ok := t.links[peerID]; ok && old.Conn != conn {
		_ = old.Conn.CloseWithError(0, "replaced")
	}
	t.links[peerID] = &PeerLink{
		PeerID: peerID,
		VIP:    vip,
		Addr:   addr,
		Conn:   conn,
		Stream: stream,
	}
	log.Printf("[CONNECTED] peer=%s vip=%s remote=%s (local_vip=%s)", peerID, vip, addr, t.VIP.String())
}

func (t *TunnelNode) removeLink(peerID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.links, peerID)
}

func (t *TunnelNode) GetLink(peerID string) *PeerLink {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.links[peerID]
}

func (t *TunnelNode) ListPeers() []*PeerLink {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]*PeerLink, 0, len(t.links))
	for _, v := range t.links {
		out = append(out, v)
	}
	return out
}

func writeFrame(w io.Writer, typ uint8, payload []byte) error {
	if len(payload) > 65535 {
		return fmt.Errorf("frame too large: %d", len(payload))
	}
	var hdr [3]byte
	hdr[0] = typ
	binary.BigEndian.PutUint16(hdr[1:3], uint16(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

func readFrame(r io.Reader) (uint8, []byte, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	typ := hdr[0]
	ln := binary.BigEndian.Uint16(hdr[1:3])
	buf := make([]byte, ln)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	return typ, buf, nil
}

func generateCertConfig() (*tls.Config, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "easyvpn-peer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
	}, nil
}
