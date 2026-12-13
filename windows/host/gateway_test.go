package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

func TestEncryptedTraffic(t *testing.T) {
	t.Setenv("YL_MEDIATOR_KEY", defaultKey)
	srv, err := start(netip.MustParseAddrPort("127.0.0.1:0"), netip.MustParseAddrPort("127.0.0.1:1"))
	if err != nil {
		t.Fatal(err)
	}
	defer srv.engine.Close()
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		c, e := tcp.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	go func() {
		var b [64]byte
		n, s, e := udp.ReadFrom(b[:])
		if e == nil {
			udp.WriteTo(b[:n], s)
		}
	}()
	srv.gateway.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		target := tcp.Addr().String()
		if network == "udp" {
			target = udp.LocalAddr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}
	key, _ := ecdh.X25519().GenerateKey(rand.Reader)
	peer, err := srv.admit(request{public: hex.EncodeToString(key.PublicKey().Bytes())})
	if err != nil {
		t.Fatal(err)
	}
	v, n, err := netstack.CreateNetTUN([]netip.Addr{peer.ip}, nil, mtu)
	if err != nil {
		t.Fatal(err)
	}
	client := device.NewDevice(v, conn.NewStdNetBind(), device.NewLogger(device.LogLevelError, "client: "))
	defer client.Close()
	cfg := fmt.Sprintf("private_key=%x\n%spublic_key=%x\nallowed_ip=0.0.0.0/0\nendpoint=127.0.0.1:%d\n\n", key.Bytes(), srv.id.params, srv.id.key.PublicKey().Bytes(), srv.port)
	if err = client.IpcSet(cfg); err != nil {
		t.Fatal(err)
	}
	if err = client.Up(); err != nil {
		t.Fatal(err)
	}
	dst := netip.MustParseAddrPort("192.0.2.1:1234")
	echo := func(c net.Conn) {
		defer c.Close()
		c.SetDeadline(time.Now().Add(4 * time.Second))
		if _, err := c.Write([]byte("hello")); err != nil {
			t.Fatal(err)
		}
		var b [5]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "hello" {
			t.Fatalf("echo failed: %v", err)
		}
	}
	u, err := n.DialUDPAddrPort(netip.AddrPort{}, dst)
	if err != nil {
		t.Fatal(err)
	}
	echo(u)
	t.Log("UDP passed")
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	c, err := n.DialContextTCPAddrPort(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	echo(c)
	t.Log("TCP passed")
}
