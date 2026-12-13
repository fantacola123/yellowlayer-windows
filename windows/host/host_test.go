package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"golang.org/x/crypto/chacha20poly1305"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Exercise the packaged binary against the upstream C++ signaling client on loopback.
func TestPackagedHost(t *testing.T) {
	host := "../../test/YellowLayerHost.exe"
	client := "../build/Release/yl_negotiate.exe"
	for _, file := range []string{host, client} {
		if _, err := os.Stat(file); err != nil {
			t.Skip("build the release executables first")
		}
	}
	t.Setenv("YL_MEDIATOR_KEY", defaultKey)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	udp := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	m := udp()
	defer m.Close()
	tmp := udp()
	addr := tmp.LocalAddr().String()
	tmp.Close()
	cmd := exec.CommandContext(ctx, host, "-listen", addr, "-mediator", m.LocalAddr().String())
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); cmd.Wait() }()
	scan := bufio.NewScanner(stdout)
	var invite string
	for scan.Scan() {
		decoded, _ := base64.StdEncoding.DecodeString(scan.Text())
		if len(decoded) > 148 && decoded[0] == 0xa6 {
			invite = scan.Text()
			break
		}
	}
	if invite == "" {
		t.Fatal("no invite")
	}
	km, _ := hex.DecodeString(defaultKey)
	a, _ := chacha20poly1305.New(derive(km, "yl-outer-v1"))
	m.SetDeadline(time.Now().Add(6 * time.Second))
	read := func(kind byte) ([]byte, netip.AddrPort) {
		var b [512]byte
		n, src, err := m.ReadFromUDPAddrPort(b[:])
		if err != nil {
			t.Fatal(err)
		}
		p := openMessage(a, b[:n])
		if len(p) < 16 || p[0] != kind {
			t.Fatalf("bad message, expected %d", kind)
		}
		return p, src
	}
	_, serverAddr := read(registerHost)
	if serverAddr.String() != addr {
		t.Fatal("wrong port")
	}
	forward := func(p []byte, kind byte, src, to netip.AddrPort) {
		p[0] = kind
		copy(p[9:13], src.Addr().AsSlice())
		be.PutUint16(p[13:15], src.Port())
		if _, err := m.WriteToUDPAddrPort(seal(a, p), to); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		c := exec.CommandContext(ctx, client, "--summary", "--system-route")
		c.Stdin = strings.NewReader(invite + "\n")
		c.Stderr = os.Stderr
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		req, clientAddr := read(registerClient)
		forward(req, peerInfo, clientAddr, serverAddr)
		reply, _ := read(hostReply)
		forward(reply, clientInfo, serverAddr, clientAddr)
		if err = c.Wait(); err != nil {
			t.Fatal(err)
		}
	}
}
