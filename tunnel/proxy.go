package tunnel

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"time"
)

const (
	FrameDialReq   uint8 = 10
	FrameDialOK    uint8 = 11
	FrameDialErr   uint8 = 12
	FrameProxyData uint8 = 13
)

func (t *TunnelNode) StartLocalSOCKS5(ctx context.Context, port int) error {
	if port <= 0 {
		return nil
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("[SOCKS5] listening on %s", addr)

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go t.handleSOCKS5Conn(ctx, c)
		}
	}()
	return nil
}

func (t *TunnelNode) handleSOCKS5Conn(ctx context.Context, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(client, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 {
		return
	}

	var host string
	switch reqHdr[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		var lnByte [1]byte
		if _, err := io.ReadFull(client, lnByte[:]); err != nil {
			return
		}
		dom := make([]byte, lnByte[0])
		if _, err := io.ReadFull(client, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = "[" + net.IP(ip[:]).String() + "]"
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	target := net.JoinHostPort(stringsTrimBrackets(host), strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:]))))

	_ = client.SetDeadline(time.Time{})

	peers := t.ListPeers()
	if len(peers) == 0 {
		_, _ = client.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	peer := peers[0]

	stream, err := peer.Conn.OpenStreamSync(ctx)
	if err != nil {
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer stream.Close()

	if err := writeFrame(stream, FrameDialReq, []byte(target)); err != nil {
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	respTyp, _, err := readFrame(stream)
	if err != nil || respTyp != FrameDialOK {
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rErr := client.Read(buf)
			if n > 0 {
				if wErr := writeFrame(stream, FrameProxyData, buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		done <- struct{}{}
	}()

	go func() {
		for {
			fTyp, payload, rErr := readFrame(stream)
			if rErr != nil {
				break
			}
			if fTyp == FrameProxyData && len(payload) > 0 {
				if _, wErr := client.Write(payload); wErr != nil {
					break
				}
			}
		}
		done <- struct{}{}
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}
}

func (t *TunnelNode) HandleProxyStream(ctx context.Context, stream interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}) {
	defer stream.Close()
	typ, targetBytes, err := readFrame(stream)
	if err != nil || typ != FrameDialReq || len(targetBytes) == 0 {
		return
	}
	target := string(targetBytes)

	d := net.Dialer{Timeout: 8 * time.Second}
	remote, err := d.DialContext(ctx, "tcp", target)
	if err != nil {
		_ = writeFrame(stream, FrameDialErr, []byte(err.Error()))
		return
	}
	defer remote.Close()

	if err := writeFrame(stream, FrameDialOK, nil); err != nil {
		return
	}

	done := make(chan struct{}, 2)
	go func() {
		for {
			fTyp, payload, rErr := readFrame(stream)
			if rErr != nil {
				break
			}
			if fTyp == FrameProxyData && len(payload) > 0 {
				if _, wErr := remote.Write(payload); wErr != nil {
					break
				}
			}
		}
		done <- struct{}{}
	}()

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, rErr := remote.Read(buf)
			if n > 0 {
				if wErr := writeFrame(stream, FrameProxyData, buf[:n]); wErr != nil {
					break
				}
			}
			if rErr != nil {
				break
			}
		}
		done <- struct{}{}
	}()

	select {
	case <-done:
	case <-ctx.Done():
	}
}

func stringsTrimBrackets(s string) string {
	if len(s) >= 2 && s[0] == '[' && s[len(s)-1] == ']' {
		return s[1 : len(s)-1]
	}
	return s
}
