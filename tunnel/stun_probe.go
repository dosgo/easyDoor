package tunnel

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/pion/stun/v3"
)

var DefaultSTUNServers = []string{
	"stun.l.google.com:19302",
	"stun1.l.google.com:19302",
	"stun.cloudflare.com:3478",
}

// DiscoverPublicIPv4 sends a STUN binding request over an existing UDP PacketConn
// so the mapped port matches the socket used for hole punching and QUIC.
func DiscoverPublicIPv4(ctx context.Context, conn *net.UDPConn, servers []string) (string, error) {
	if len(servers) == 0 {
		servers = DefaultSTUNServers
	}
	for _, srv := range servers {
		raddr, err := net.ResolveUDPAddr("udp4", srv)
		if err != nil {
			continue
		}
		addr, err := stunOnce(ctx, conn, raddr)
		if err == nil && addr != "" {
			return addr, nil
		}
	}
	return "", fmt.Errorf("all STUN servers failed")
}

func stunOnce(ctx context.Context, conn *net.UDPConn, raddr *net.UDPAddr) (string, error) {
	msg := stun.MustBuild(stun.TransactionID, stun.BindingRequest)
	_ = conn.SetWriteDeadline(time.Now().Add(1500 * time.Millisecond))
	if _, err := conn.WriteToUDP(msg.Raw, raddr); err != nil {
		return "", err
	}

	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		default:
		}
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			return "", err
		}
		if !from.IP.Equal(raddr.IP) || from.Port != raddr.Port {
			continue
		}
		var resp stun.Message
		resp.Raw = append([]byte(nil), buf[:n]...)
		if err := resp.Decode(); err != nil {
			continue
		}
		var xorAddr stun.XORMappedAddress
		if err := xorAddr.GetFrom(&resp); err == nil {
			return fmt.Sprintf("%s:%d", xorAddr.IP.String(), xorAddr.Port), nil
		}
		var mapped stun.MappedAddress
		if err := mapped.GetFrom(&resp); err == nil {
			return fmt.Sprintf("%s:%d", mapped.IP.String(), mapped.Port), nil
		}
	}
}

// CollectCandidateAddrs returns STUN-mapped public IPv4 first, then local interface IPv4/IPv6.
func CollectCandidateAddrs(ctx context.Context, conn *net.UDPConn, stunServers []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}

	if pub, err := DiscoverPublicIPv4(ctx, conn, stunServers); err == nil {
		add(pub)
	}

	localUDP, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return out
	}
	port := localUDP.Port

	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
					continue
				}
				if ip4 := ip.To4(); ip4 != nil {
					add(fmt.Sprintf("%s:%d", ip4.String(), port))
				} else if ip.To16() != nil {
					add(fmt.Sprintf("[%s]:%d", ip.String(), port))
				}
			}
		}
	}
	return out
}
