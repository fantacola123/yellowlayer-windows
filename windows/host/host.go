package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
)

// One socket keeps the endpoint advertised by the mediator identical to the
// endpoint on which AmneziaWG handshakes arrive, including behind NAT.
type sharedBind struct {
	conn.Bind
	listen   netip.Addr
	mediator netip.AddrPort
	socket   atomic.Pointer[net.UDPConn]
	messages chan []byte
}

func (b *sharedBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(b.listen, port)))
	if err != nil {
		return nil, 0, err
	}
	if !b.socket.CompareAndSwap(nil, c) {
		c.Close()
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	read := func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		for {
			n, from, err := c.ReadFromUDPAddrPort(packets[0])
			if err != nil {
				return 0, err
			}
			if from == b.mediator {
				if n <= 308 {
					select {
					case b.messages <- append([]byte(nil), packets[0][:n]...):
					default:
					}
				}
				continue
			}
			sizes[0] = n
			eps[0] = &conn.StdNetEndpoint{AddrPort: from}
			return 1, nil
		}
	}
	return []conn.ReceiveFunc{read}, c.LocalAddr().(*net.UDPAddr).AddrPort().Port(), nil
}
func (b *sharedBind) BatchSize() int { return 1 }
func (b *sharedBind) Close() error {
	if c := b.socket.Swap(nil); c != nil {
		return c.Close()
	}
	return nil
}
func (b *sharedBind) write(packet []byte, to netip.AddrPort) error {
	c := b.socket.Load()
	if c == nil {
		return net.ErrClosed
	}
	_, err := c.WriteToUDPAddrPort(packet, to)
	return err
}
func (b *sharedBind) Send(bufs [][]byte, to conn.Endpoint) error {
	ep, ok := to.(*conn.StdNetEndpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	for _, packet := range bufs {
		if err := b.write(packet, ep.AddrPort); err != nil {
			return err
		}
	}
	return nil
}

type server struct {
	id      *identity
	bind    *sharedBind
	gateway *gateway
	engine  *device.Device
	peers   map[string]*session
	replay  map[[8]byte]time.Time
	port    uint16
}

func start(listen, mediator netip.AddrPort) (*server, error) {
	id, err := newIdentity(mediator)
	if err != nil {
		return nil, err
	}
	gw, err := newGateway()
	if err != nil {
		return nil, err
	}
	b := &sharedBind{Bind: conn.NewStdNetBind(), listen: listen.Addr(), mediator: mediator, messages: make(chan []byte, 64)}
	engine := device.NewDevice(gw, b, device.NewLogger(device.LogLevelError, "AWG: "))
	cfg := fmt.Sprintf("private_key=%x\nlisten_port=%d\n%s\n", id.key.Bytes(), listen.Port(), id.params)
	if err = engine.IpcSet(cfg); err == nil {
		err = engine.Up()
	}
	if err != nil {
		engine.Close()
		return nil, err
	}
	port := b.socket.Load().LocalAddr().(*net.UDPAddr).AddrPort().Port()
	return &server{id, b, gw, engine, make(map[string]*session), make(map[[8]byte]time.Time), port}, nil
}

func (s *server) register() error {
	addr := netip.AddrPortFrom(netip.IPv4Unspecified(), s.port)
	return s.bind.write(s.id.packet(registerHost, addr, nil), s.id.mediator)
}

func address6(ip netip.Addr) netip.Addr {
	return netip.MustParseAddr(fmt.Sprintf("fd00:8::%d", ip.As4()[3]))
}

func (s *server) admit(r request) (*session, error) {
	if p := s.peers[r.public]; p != nil {
		return p, nil
	}
	first := num(0, 248)
	for n := 0; n < 248; n++ {
		ip := netip.AddrFrom4([4]byte{10, 8, 0, byte(2 + (first+n)%248)})
		if _, ok := s.gateway.sessions.Load(ip); ok {
			continue
		}
		v6 := address6(ip)
		// AmneziaWG learns the real peer endpoint from its authenticated handshake.
		cfg := fmt.Sprintf("public_key=%s\nallowed_ip=%s/32\nallowed_ip=%s/128\n\n", r.public, ip, v6)
		if err := s.engine.IpcSet(cfg); err != nil {
			return nil, err
		}
		ctx, cancel := context.WithCancel(context.Background())
		p := &session{ip, r.public, time.Now(), ctx, cancel}
		s.gateway.sessions.Store(ip, p)
		s.gateway.sessions.Store(v6, p)
		s.peers[p.key] = p
		log.Printf("Выдан адрес %s", ip)
		return p, nil
	}
	return nil, errors.New("нет свободных адресов")
}

func (s *server) remove(p *session) {
	if s.peers[p.key] != p {
		return
	}
	if err := s.engine.IpcSet("public_key=" + p.key + "\nremove=true\n\n"); err != nil {
		log.Print("Не удалось удалить узел: ", err)
		return
	}
	p.cancel()
	s.gateway.sessions.Delete(p.ip)
	s.gateway.sessions.Delete(address6(p.ip))
	delete(s.peers, p.key)
	log.Printf("Отключён %s", p.ip)
}

func (s *server) incoming(wire []byte) {
	r, ok := s.id.decode(wire)
	if !ok {
		return
	}
	if _, seen := s.replay[r.nonce]; seen || len(s.replay) >= 8192 {
		return
	}
	s.replay[r.nonce] = time.Now()
	p, err := s.admit(r)
	if err != nil {
		log.Print(err)
		return
	}
	punch := func() {
		buf := make([]byte, num(32, 65))
		rand.Read(buf)
		s.bind.write(buf, r.peer)
	}
	punch()
	if err = s.bind.write(s.id.reply(r, p.ip), s.id.mediator); err != nil {
		log.Print(err)
	}
	go func() {
		for n := 0; n < 7; n++ {
			select {
			case <-p.ctx.Done():
				return
			case <-time.After(time.Duration(num(30, 51)) * time.Millisecond):
				punch()
			}
		}
	}()
}

func (s *server) cleanup(now time.Time) {
	for nonce, t := range s.replay {
		if now.Sub(t) > 245*time.Second {
			delete(s.replay, nonce)
		}
	}
	if len(s.peers) == 0 {
		return
	}
	status, err := s.engine.IpcGet()
	if err != nil {
		log.Print(err)
		return
	}
	var p *session
	for _, line := range strings.Split(status, "\n") {
		name, value, _ := strings.Cut(line, "=")
		switch name {
		case "public_key":
			p = s.peers[value]
		case "last_handshake_time_sec":
			if p == nil {
				continue
			}
			stamp, err := strconv.ParseInt(value, 10, 64)
			if err != nil {
				continue
			}
			if (stamp == 0 && now.Sub(p.created) > 90*time.Second) || (stamp > 0 && now.Sub(time.Unix(stamp, 0)) > 5*time.Minute) {
				s.remove(p)
			}
		}
	}
}

func (s *server) run(ctx context.Context) error {
	heartbeat := time.NewTicker(10 * time.Second)
	defer heartbeat.Stop()
	gc := time.NewTicker(30 * time.Second)
	defer gc.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-s.engine.Wait():
			return errors.New("движок остановлен")
		case msg := <-s.bind.messages:
			s.incoming(msg)
		case p := <-s.gateway.disconnect:
			s.remove(p)
		case <-heartbeat.C:
			if err := s.register(); err != nil {
				log.Print("Посредник: ", err)
			}
		case now := <-gc.C:
			s.cleanup(now)
		}
	}
}
