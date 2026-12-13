package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const mtu = 1380

var control = netip.MustParseAddrPort("10.8.0.1:51822")

// A packet interface inside this process. No changes to Windows routes or firewall.
type gateway struct {
	link       *channel.Endpoint
	stack      *stack.Stack
	events     chan tun.Event
	stop       sync.Once
	sessions   sync.Map // tunnel address -> *session
	disconnect chan *session
	slots      chan struct{}
	dial       func(context.Context, string, string) (net.Conn, error)
}

type session struct {
	ip      netip.Addr
	key     string
	created time.Time
	ctx     context.Context
	cancel  context.CancelFunc
}

func newGateway() (*gateway, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	d := net.Dialer{Timeout: 12 * time.Second}
	g := &gateway{link: channel.New(1024, mtu, ""), stack: s, events: make(chan tun.Event), dial: d.DialContext,
		disconnect: make(chan *session, 256), slots: make(chan struct{}, 4096)}
	for _, err := range []tcpip.Error{s.CreateNIC(1, g.link), s.SetPromiscuousMode(1, true), s.SetSpoofing(1, true)} {
		if err != nil {
			g.Close()
			return nil, fmt.Errorf("virtual network: %s", err)
		}
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: 1})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: 1})
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 0, 512, g.tcp).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, g.udp).HandlePacket)
	return g, nil
}

func (g *gateway) Name() (string, error)    { return "YellowLayer", nil }
func (g *gateway) File() *os.File           { return nil }
func (g *gateway) Events() <-chan tun.Event { return g.events }
func (g *gateway) MTU() (int, error)        { return mtu, nil }
func (g *gateway) BatchSize() int           { return 1 }
func (g *gateway) Close() error {
	g.stop.Do(func() {
		g.sessions.Range(func(_, v any) bool { v.(*session).cancel(); return true })
		g.stack.Close()
		g.link.Close()
		close(g.events)
	})
	return nil
}

func (g *gateway) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := g.link.ReadContext(context.Background())
	if pkt.IsNil() {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	view := pkt.ToView()
	defer view.Release()
	if view.Size() > len(bufs[0])-offset {
		return 0, io.ErrShortBuffer
	}
	sizes[0] = copy(bufs[0][offset:], view.AsSlice())
	return 1, nil
}

func (g *gateway) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if len(b) <= offset {
			continue
		}
		b = b[offset:]
		var protocol tcpip.NetworkProtocolNumber
		switch b[0] >> 4 {
		case 4:
			protocol = ipv4.ProtocolNumber
		case 6:
			protocol = ipv6.ProtocolNumber
		default:
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
		g.link.InjectInbound(protocol, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

func (g *gateway) flow(id stack.TransportEndpointID) (*session, netip.AddrPort) {
	src, _ := netip.AddrFromSlice(id.RemoteAddress.AsSlice())
	dst, _ := netip.AddrFromSlice(id.LocalAddress.AsSlice())
	v, ok := g.sessions.Load(src)
	if !ok || !dst.IsGlobalUnicast() || id.LocalPort == 0 {
		return nil, netip.AddrPort{}
	}
	select {
	case g.slots <- struct{}{}:
		return v.(*session), netip.AddrPortFrom(dst, id.LocalPort)
	default:
		return nil, netip.AddrPort{}
	}
}
func (g *gateway) release() { <-g.slots }

func (g *gateway) tcp(r *tcp.ForwarderRequest) {
	session, dst := g.flow(r.ID())
	if session == nil {
		r.Complete(true)
		return
	}
	defer g.release()
	out, err := g.dial(session.ctx, "tcp", dst.String())
	if err != nil {
		r.Complete(true)
		return
	}
	defer out.Close()
	var q waiter.Queue
	ep, failure := r.CreateEndpoint(&q)
	r.Complete(failure != nil)
	if failure != nil {
		return
	}
	in := gonet.NewTCPConn(&q, ep)
	defer in.Close()
	stop := context.AfterFunc(session.ctx, func() { in.Close(); out.Close() })
	defer stop()
	done := make(chan struct{})
	go func() {
		io.Copy(out, in)
		out.(*net.TCPConn).CloseWrite()
		close(done)
	}()
	io.Copy(in, out)
	in.CloseWrite()
	// Allow the client to finish a half-closed upload.
	in.SetReadDeadline(time.Now().Add(30 * time.Second))
	out.SetWriteDeadline(time.Now().Add(30 * time.Second))
	<-done
}

func (g *gateway) udp(r *udp.ForwarderRequest) {
	session, dst := g.flow(r.ID())
	if session == nil {
		return
	}
	var q waiter.Queue
	ep, err := r.CreateEndpoint(&q)
	if err != nil {
		g.release()
		return
	}
	in := gonet.NewUDPConn(g.stack, &q, ep)
	go func() {
		defer g.release()
		defer in.Close()
		stop := context.AfterFunc(session.ctx, func() { in.Close() })
		defer stop()
		if dst == control {
			var b [128]byte
			for {
				in.SetReadDeadline(time.Now().Add(40 * time.Second))
				n, err := in.Read(b[:])
				if err != nil {
					return
				}
				if n == 1 && b[0] == 4 {
					select {
					case g.disconnect <- session:
					case <-session.ctx.Done():
					}
					return
				}
			}
		}
		out, dialErr := g.dial(session.ctx, "udp", dst.String())
		if dialErr != nil {
			return
		}
		defer out.Close()
		stopUDP := context.AfterFunc(session.ctx, func() { out.Close() })
		defer stopUDP()
		// Keep the mapping alive while there is traffic in either direction.
		relay := func(to, from net.Conn) {
			b := make([]byte, 65535)
			for {
				until := time.Now().Add(90 * time.Second)
				from.SetReadDeadline(until)
				to.SetReadDeadline(until)
				n, err := from.Read(b)
				if err != nil {
					return
				}
				if _, err = to.Write(b[:n]); err != nil {
					return
				}
			}
		}
		go func() { defer in.Close(); relay(in, out) }()
		relay(out, in)
	}()
}
