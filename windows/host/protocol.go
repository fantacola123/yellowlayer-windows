// YellowLayer v1 wire format. See src/bundle.c and nathole/sigproto.c.
package main

import (
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"os"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const defaultMediator = "185.191.239.231:8888"

// Public compatibility key from the upstream mediator. Never use as a host secret.
const defaultKey = "53f6e53d386b3b84228fa847210b17856ebbde3f631ed57339c2c87d33afb059"
const (
	registerHost   = 1
	registerClient = 2
	peerInfo       = 3
	hostReply      = 5
	clientInfo     = 6
)

var be = binary.BigEndian

type identity struct {
	mediator       netip.AddrPort
	key            *ecdh.PrivateKey
	outer, inner   cipher.AEAD
	id             [8]byte
	invite, params string
}

func num(minimum, count int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(count)))
	if err != nil {
		panic(err)
	}
	return minimum + int(v.Int64())
}

func derive(k []byte, label string) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte(label))
	return m.Sum(nil)
}

func newIdentity(mediator netip.AddrPort) (*identity, error) {
	raw := os.Getenv("YL_MEDIATOR_KEY")
	if raw == "" {
		raw = defaultKey
	}
	km, err := hex.DecodeString(raw)
	if err != nil || len(km) != 32 {
		return nil, errors.New("YL_MEDIATOR_KEY requires 64 hexadecimal characters")
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	kh := make([]byte, 32)
	rand.Read(kh)
	id := &identity{key: key, mediator: mediator}
	id.outer, _ = chacha20poly1305.New(derive(km, "yl-outer-v1"))
	id.inner, _ = chacha20poly1305.New(derive(kh, "yl-inner-v1"))
	copy(id.id[:], derive(kh, "yl-hostid-v1"))
	ip := mediator.Addr().String()
	b := append([]byte{0xa6, byte(len(ip))}, ip...)
	b = be.AppendUint16(b, mediator.Port())
	b = base64.StdEncoding.AppendEncode(b, key.PublicKey().Bytes())
	b = append(b, km...)
	b = append(b, kh...)
	values := []int{num(3, 6), num(40, 30), num(70, 800), num(15, 100), num(15, 100)}
	for values[3]+56 == values[4] {
		values[4] = num(15, 100)
	}
	used := map[int]bool{}
	for len(values) < 9 {
		h := num(1000000000, 1000000000)
		if !used[h] {
			used[h] = true
			values = append(values, h)
		}
	}
	for i, k := range []string{"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"} {
		b = be.AppendUint32(b, uint32(values[i]))
		id.params += fmt.Sprintf("%s=%d\n", k, values[i])
	}
	id.invite = base64.StdEncoding.EncodeToString(b)
	return id, nil
}

func seal(a cipher.AEAD, body []byte) []byte {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	plain := be.AppendUint64(nil, uint64(time.Now().Unix()))
	return a.Seal(nonce, nonce, append(plain, body...), nil)
}

func openMessage(a cipher.AEAD, wire []byte) []byte {
	if len(wire) < 36 || len(wire) > 308 {
		return nil
	}
	p, err := a.Open(nil, wire[:12], wire[12:], nil)
	if err != nil {
		return nil
	}
	now := time.Now().Unix()
	stamp := int64(be.Uint64(p))
	if stamp < now-120 || stamp > now+120 {
		return nil
	}
	return p[8:]
}

func (i *identity) packet(kind byte, peer netip.AddrPort, blob []byte) []byte {
	body := append([]byte{kind}, i.id[:]...)
	body = append(body, peer.Addr().AsSlice()...)
	body = be.AppendUint16(body, peer.Port())
	body = append(body, byte(len(blob)))
	body = append(body, blob...)
	return seal(i.outer, append(body, make([]byte, num(0, 97))...))
}

type request struct {
	peer   netip.AddrPort
	nonce  [8]byte
	public string
}

func (i *identity) decode(wire []byte) (request, bool) {
	outer := openMessage(i.outer, wire)
	if len(outer) < 16 || outer[0] != peerInfo || !hmac.Equal(i.id[:], outer[1:9]) || outer[15] != 89 || len(outer) < 105 {
		return request{}, false
	}
	inner := openMessage(i.inner, outer[16:105])
	if len(inner) != 53 || inner[0] != 1 {
		return request{}, false
	}
	key, err := base64.StdEncoding.Strict().DecodeString(string(inner[9:]))
	if err != nil || len(key) != 32 || hmac.Equal(key, i.key.PublicKey().Bytes()) {
		return request{}, false
	}
	remote, err := ecdh.X25519().NewPublicKey(key)
	if err != nil {
		return request{}, false
	}
	if _, err = i.key.ECDH(remote); err != nil {
		return request{}, false
	}
	addr := netip.AddrFrom4([4]byte(outer[9:13]))
	peer := netip.AddrPortFrom(addr, be.Uint16(outer[13:15]))
	if peer.Port() == 0 || (!addr.IsGlobalUnicast() && !(addr.IsLoopback() && i.mediator.Addr().IsLoopback())) {
		return request{}, false
	}
	return request{peer, [8]byte(inner[1:9]), hex.EncodeToString(key)}, true
}

func (i *identity) reply(r request, ip netip.Addr) []byte {
	body := append([]byte{2}, r.nonce[:]...)
	body = append(body, ip.String()+"/24\x00"...)
	return i.packet(hostReply, r.peer, seal(i.inner, body))
}
