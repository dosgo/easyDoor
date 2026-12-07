package signaling

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"easyvpn/identity"

	libp2p "github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/multiformats/go-multiaddr"
)

type PeerCard struct {
	NodeID    string   `json:"node_id"`
	VirtualIP string   `json:"vip"`
	Addrs     []string `json:"addrs"`
	UpdatedAt int64    `json:"updated_at"`
}

type Signaler interface {
	Publish(ctx context.Context, card PeerCard) error
	FetchPeers(ctx context.Context, selfNodeID string) ([]PeerCard, error)
	Close() error
}

// --- 1. libp2p Kad-DHT Signaler ---

type SimpleLibp2pExchange struct {
	ctx    context.Context
	cancel context.CancelFunc
	close  func() error
	km     identity.KeyMaterial
	mu     sync.RWMutex
	peers  map[string]PeerCard
}

func NewSimpleLibp2pExchange(parent context.Context, km identity.KeyMaterial, listenPort int) (*SimpleLibp2pExchange, error) {
	ctx, cancel := context.WithCancel(parent)
	h, err := libp2p.New(
		libp2p.ListenAddrStrings(
			fmt.Sprintf("/ip4/0.0.0.0/udp/%d/quic-v1", listenPort),
		),
	)
	if err != nil {
		cancel()
		return nil, err
	}
	kdht, err := dht.New(ctx, h, dht.Mode(dht.ModeAuto))
	if err != nil {
		_ = h.Close()
		cancel()
		return nil, err
	}
	for _, bp := range dht.DefaultBootstrapPeers {
		go func(addr multiaddr.Multiaddr) {
			cCtx, cCancel := context.WithTimeout(ctx, 6*time.Second)
			defer cCancel()
			_ = h.Connect(cCtx, peerAddrInfoFromMultiaddr(addr))
		}(bp)
	}
	_ = kdht.Bootstrap(ctx)

	ex := &SimpleLibp2pExchange{
		ctx:    ctx,
		cancel: cancel,
		close: func() error {
			_ = kdht.Close()
			return h.Close()
		},
		km:    km,
		peers: make(map[string]PeerCard),
	}

	protoID := "/easyvpn/card/" + km.RoomHex
	h.SetStreamHandler(protocol.ID(protoID), func(st network.Stream) {
		defer st.Close()
		buf := make([]byte, 4096)
		n, err := st.Read(buf)
		if err == nil && n > 0 {
			var incoming PeerCard
			if dec, dErr := identity.DecryptPayload(km.CipherKey, buf[:n]); dErr == nil {
				if json.Unmarshal(dec, &incoming) == nil && incoming.NodeID != "" {
					ex.mu.Lock()
					ex.peers[incoming.NodeID] = incoming
					ex.mu.Unlock()
				}
			}
		}
		ex.mu.RLock()
		selfCard, ok := ex.peers["_self"]
		ex.mu.RUnlock()
		if ok {
			if raw, jErr := json.Marshal(selfCard); jErr == nil {
				if enc, eErr := identity.EncryptPayload(km.CipherKey, raw); eErr == nil {
					_, _ = st.Write(enc)
				}
			}
		}
	})

	go func() {
		ticker := time.NewTicker(25 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, bp := range dht.DefaultBootstrapPeers {
					cCtx, cCancel := context.WithTimeout(ctx, 5*time.Second)
					_ = h.Connect(cCtx, peerAddrInfoFromMultiaddr(bp))
					cCancel()
				}
			}
		}
	}()

	return ex, nil
}

func (e *SimpleLibp2pExchange) Publish(_ context.Context, card PeerCard) error {
	e.mu.Lock()
	e.peers["_self"] = card
	e.mu.Unlock()
	return nil
}

func (e *SimpleLibp2pExchange) FetchPeers(_ context.Context, selfNodeID string) ([]PeerCard, error) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []PeerCard
	for k, v := range e.peers {
		if k == "_self" || v.NodeID == "" || v.NodeID == selfNodeID {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

func (e *SimpleLibp2pExchange) Close() error {
	e.cancel()
	return e.close()
}

func peerAddrInfoFromMultiaddr(ma multiaddr.Multiaddr) peer.AddrInfo {
	info, err := peer.AddrInfoFromP2pAddr(ma)
	if err != nil || info == nil {
		return peer.AddrInfo{}
	}
	return *info
}

// --- 2. Object Storage / Cloud Slot Signaler (Qiniu / Aliyun / Tencent / Custom HTTP) ---

type OSSConfig struct {
	Endpoint  string
	Bucket    string
	AccessKey string
	SecretKey string
	Region    string

	PutURL string
	GetURL string
	Token  string
}

const DefaultCOSRegion = "ap-guangzhou"

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateCOS validates the labels used to derive a bucket-specific COS endpoint.
func (c OSSConfig) ValidateCOS() error {
	if !dnsLabel.MatchString(c.Bucket) || (c.Region != "" && !dnsLabel.MatchString(c.Region)) {
		return fmt.Errorf("COS 存储桶或区域格式无效，存储桶应含 APPID 后缀")
	}
	return nil
}

type OSSSignaler struct {
	cfg    OSSConfig
	km     identity.KeyMaterial
	client *http.Client
}

func NewOSSSignaler(cfg OSSConfig, km identity.KeyMaterial) *OSSSignaler {
	if cfg.Endpoint == "" && cfg.Region == "" {
		cfg.Region = DefaultCOSRegion
	}
	return &OSSSignaler{
		cfg:    cfg,
		km:     km,
		client: &http.Client{Timeout: 8 * time.Second},
	}
}

func (o *OSSSignaler) objectURL() (string, error) {
	if o.cfg.Endpoint == "" {
		if err := o.cfg.ValidateCOS(); err != nil {
			return "", err
		}
		return fmt.Sprintf("https://%s.cos.%s.myqcloud.com/%s", o.cfg.Bucket, o.cfg.Region, o.km.ObjectKey), nil
	}
	return fmt.Sprintf("%s/%s/%s", strings.TrimRight(o.cfg.Endpoint, "/"), o.cfg.Bucket, o.km.ObjectKey), nil
}

func (o *OSSSignaler) Publish(ctx context.Context, card PeerCard) error {
	raw, err := json.Marshal(card)
	if err != nil {
		return err
	}
	enc, err := identity.EncryptPayload(o.km.CipherKey, raw)
	if err != nil {
		return err
	}

	if o.cfg.PutURL != "" {
		url := strings.ReplaceAll(o.cfg.PutURL, "{key}", o.km.ObjectKey)
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(enc))
		if err != nil {
			return err
		}
		if o.cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+o.cfg.Token)
		}
		resp, err := o.client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 300 {
			return fmt.Errorf("custom slot PUT status %d", resp.StatusCode)
		}
		return nil
	}

	objURL, err := o.objectURL()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, objURL, bytes.NewReader(enc))
	if err != nil {
		return err
	}
	o.signS3V4(req, enc)
	resp, err := o.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("S3 PUT status %d: %s", resp.StatusCode, string(body))
	}
	return nil
}

func (o *OSSSignaler) FetchPeers(ctx context.Context, selfNodeID string) ([]PeerCard, error) {
	var body []byte
	if o.cfg.GetURL != "" {
		url := strings.ReplaceAll(o.cfg.GetURL, "{key}", o.km.ObjectKey)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		if o.cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+o.cfg.Token)
		}
		resp, err := o.client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("custom slot GET status %d", resp.StatusCode)
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if err != nil {
			return nil, err
		}
	} else {
		objURL, err := o.objectURL()
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, objURL, nil)
		if err != nil {
			return nil, err
		}
		o.signS3V4(req, nil)
		resp, err := o.client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return nil, nil
		}
		if resp.StatusCode >= 300 {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
			return nil, fmt.Errorf("S3 GET status %d: %s", resp.StatusCode, string(b))
		}
		body, err = io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		if err != nil {
			return nil, err
		}
	}

	if len(body) == 0 {
		return nil, nil
	}
	dec, err := identity.DecryptPayload(o.km.CipherKey, body)
	if err != nil {
		return nil, err
	}
	var card PeerCard
	if err := json.Unmarshal(dec, &card); err != nil {
		return nil, err
	}
	if time.Now().Unix()-card.UpdatedAt > 300 {
		return nil, nil
	}
	if card.NodeID == "" || card.NodeID == selfNodeID {
		return nil, nil
	}
	return []PeerCard{card}, nil
}

func (o *OSSSignaler) Close() error { return nil }

func (o *OSSSignaler) signS3V4(req *http.Request, payload []byte) {
	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	region := o.cfg.Region
	if region == "" {
		region = "us-east-1"
	}

	payloadHash := sha256Hex(payload)
	req.Header.Set("Host", req.URL.Host)
	req.Header.Set("x-amz-date", amzDate)
	req.Header.Set("x-amz-content-sha256", payloadHash)

	canonicalURI := req.URL.EscapedPath()
	if canonicalURI == "" {
		canonicalURI = "/"
	}
	canonicalHeaders := fmt.Sprintf("host:%s\nx-amz-content-sha256:%s\nx-amz-date:%s\n", req.URL.Host, payloadHash, amzDate)
	signedHeaders := "host;x-amz-content-sha256;x-amz-date"

	canonicalReq := strings.Join([]string{
		req.Method,
		canonicalURI,
		req.URL.RawQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	credScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credScope,
		sha256Hex([]byte(canonicalReq)),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+o.cfg.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		o.cfg.AccessKey, credScope, signedHeaders, sig)
	req.Header.Set("Authorization", auth)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
