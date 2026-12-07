package app

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"easyvpn/signaling"
)

type nodeConfig struct {
	Key       string              `json:"key"`
	Mode      string              `json:"mode"`
	Port      int                 `json:"port"`
	SOCKSPort int                 `json:"socks_port"`
	STUN      string              `json:"stun"`
	OSS       signaling.OSSConfig `json:"oss"`
}

func defaultConfig() nodeConfig {
	return nodeConfig{
		Mode: "auto", SOCKSPort: 1080,
		STUN: "stun.l.google.com:19302,stun.cloudflare.com:3478",
		OSS:  signaling.OSSConfig{Region: signaling.DefaultCOSRegion},
	}
}

func (c nodeConfig) validate() (string, error) {
	if strings.TrimSpace(c.Key) == "" {
		return "", fmt.Errorf("请设置共享密钥")
	}
	if c.Port < 0 || c.Port > 65535 || c.SOCKSPort < 0 || c.SOCKSPort > 65535 {
		return "", fmt.Errorf("端口必须在 0 到 65535 之间")
	}
	mode, err := resolveMode(c.Mode, c.OSS)
	if err != nil {
		return "", err
	}
	if (mode == "libp2p" || mode == "both") && c.Port == 65535 {
		return "", fmt.Errorf("libp2p 需要相邻的 UDP 端口，请将 UDP 端口设为 0 到 65534")
	}
	if mode == "oss" || mode == "both" {
		for _, field := range []struct{ name, value string }{
			{"S3 端点", c.OSS.Endpoint}, {"PUT URL", c.OSS.PutURL}, {"GET URL", c.OSS.GetURL},
		} {
			if field.value == "" {
				continue
			}
			u, err := url.Parse(strings.ReplaceAll(field.value, "{key}", "example"))
			if err != nil || u.Hostname() == "" || (u.Scheme != "https" && u.Scheme != "http") {
				return "", fmt.Errorf("%s 必须是有效的 HTTP 或 HTTPS 地址", field.name)
			}
		}
	}
	return mode, nil
}

func loadConfig(path string) (nodeConfig, error) {
	c := defaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return defaultConfig(), err
	}
	return c, nil
}

func saveConfig(path string, cfg nodeConfig) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".easyvpn-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(cfg); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
