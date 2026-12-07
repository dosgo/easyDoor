package signaling

import (
	"testing"

	"easyvpn/identity"
)

func TestOSSObjectURL(t *testing.T) {
	km := identity.KeyMaterial{ObjectKey: "room/peers.enc"}
	for _, tc := range []struct {
		cfg  OSSConfig
		want string
	}{
		{OSSConfig{Bucket: "example-1250000000"}, "https://example-1250000000.cos.ap-guangzhou.myqcloud.com/room/peers.enc"},
		{OSSConfig{Bucket: "example-1250000000", Region: "ap-shanghai"}, "https://example-1250000000.cos.ap-shanghai.myqcloud.com/room/peers.enc"},
		{OSSConfig{Bucket: "example", Endpoint: "https://s3.example.com/"}, "https://s3.example.com/example/room/peers.enc"},
	} {
		got, err := NewOSSSignaler(tc.cfg, km).objectURL()
		if err != nil || got != tc.want {
			t.Errorf("objectURL() = %q, %v; want %q", got, err, tc.want)
		}
	}
}
