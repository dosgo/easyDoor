package identity

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
)

type KeyMaterial struct {
	CipherKey []byte // 32 bytes for AES-256-GCM
	RoomHex   string // hex room id derived from key
	DHTKey    string // key used in DHT lookup
	ObjectKey string // object key used in OSS/Qiniu/Aliyun/Tencent
}

func DeriveKeyMaterial(secretKey string) KeyMaterial {
	sum := sha256.Sum256([]byte("easyvpn-v1:" + secretKey))
	roomHex := hex.EncodeToString(sum[:8])
	return KeyMaterial{
		CipherKey: sum[:],
		RoomHex:   roomHex,
		DHTKey:    "/easyvpn/v1/peers/" + roomHex,
		ObjectKey: "easyvpn/" + roomHex + "/peers.enc",
	}
}

func EncryptPayload(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, nil), nil
}

func DecryptPayload(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return nil, errors.New("ciphertext too short")
	}
	nonce, ct := data[:ns], data[ns:]
	return gcm.Open(nil, nonce, ct, nil)
}

// VirtualIPForNode generates a deterministic 10.66.x.x IPv4 in /16 subnet.
func VirtualIPForNode(nodeID string) net.IP {
	h := sha256.Sum256([]byte("easyvpn-vip:" + nodeID))
	b2 := h[0]
	b3 := h[1]
	if b3 == 0 || b3 == 255 {
		b3 = 42
	}
	return net.IPv4(10, 66, b2, b3)
}

func RandomNodeID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
