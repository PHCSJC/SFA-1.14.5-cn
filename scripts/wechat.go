package hysteria

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	mrand "math/rand"
	"net"
	"sync"
	"time"
)

// WeChat video call header, copied byte for byte from hysteria v1.3.5
// core/pktconns/wechat/obfs.go.
//
// The server expects every UDP datagram to start with a 13-byte prefix that
// looks like a WeChat video call payload, and the real QUIC bytes to follow it:
//
//	[0]      0xa1                 fixed
//	[1]      0x08                 fixed
//	[2:6]    big-endian uint32    sequence number, starts random & 0xffff, ++
//	[6]      0x00                 fixed
//	[7]      0x10                 fixed
//	[8]      0x11                 fixed
//	[9]      0x18                 fixed
//	[10]     0x30                 fixed
//	[11]     0x22                 fixed
//	[12]     0x30                 fixed
//
// The header is per *datagram*, not per stream: hysteria v1 wraps a
// net.PacketConn (core/pktconns/wechat/obfs.go implements ReadFrom/WriteTo),
// so every QUIC packet carries its own header. sing's UDP dialer returns a
// connected socket where one Write is one datagram, so wrapping it here keeps
// the same one-header-per-packet behaviour.
//
// On top of the header hysteria v1 optionally applies XPlus obfuscation to the
// payload only (never to the 13-byte header). Both layers are active when the
// server config has `protocol: wechat-video` plus `obfs: <password>`.
const (
	wechatHeaderLen  = 13
	wechatMaxUDPSize = 65535
)

// XPlus obfuscation, inlined.
//
// Why this is a copy instead of a call
// ------------------------------------
// sing-quic used to export `XPlusCodec` (Encode/Decode over a byte slice),
// which is exactly the shape needed here: we add the 13-byte WeChat header to
// a datagram, then obfuscate only the payload that follows.
//
// In the 20261130 release sing-quic replaced that codec with a
// `XPlusPacketConn` wrapper, whose ordering is the opposite of ours:
//
//	upstream:  QUIC -> XPlusPacketConn -> socket     (XPlus outermost)
//	here:      QUIC -> WeChatConn{header + XPlus}    (header innermost)
//
// The server applies XPlus to the PacketConn and the header is written by the
// datagram relay, so the wire order must stay "header first, then obfuscated
// payload". Adopting the new wrapper would put XPlus outside the header and the
// server would reject every packet.
//
// The algorithm itself is fixed and tiny, so it is reproduced here verbatim
// from sing-quic's hysteria/xplus.go:
//
//	wire = salt(16 random bytes) || (payload XOR sha256(key || salt))
//
// Keeping a local copy means this file no longer depends on sing-quic's
// removed API, so the sing-quic version can follow upstream again.
const wechatXPlusSaltLen = 16

type xplusCodec struct {
	key        []byte
	randAccess sync.Mutex
	rand       *mrand.Rand
}

func newXPlusCodec(key []byte) *xplusCodec {
	return &xplusCodec{
		key:  key[:len(key):len(key)],
		rand: mrand.New(mrand.NewSource(time.Now().UnixNano())),
	}
}

// encode prepends a random salt and XORs the payload with sha256(key||salt).
func (c *xplusCodec) encode(payload []byte) []byte {
	out := make([]byte, wechatXPlusSaltLen+len(payload))
	salt := out[:wechatXPlusSaltLen]

	c.randAccess.Lock()
	_, _ = c.rand.Read(salt)
	c.randAccess.Unlock()

	key := sha256.Sum256(append(c.key, salt...))
	for i, b := range payload {
		out[wechatXPlusSaltLen+i] = b ^ key[i%sha256.Size]
	}
	return out
}

// decode strips and validates the salt, then XORs the payload back.
// ok is false when the datagram is too short to be a valid XPlus frame.
func (c *xplusCodec) decode(frame []byte) ([]byte, bool) {
	if len(frame) <= wechatXPlusSaltLen {
		return nil, false
	}
	key := sha256.Sum256(append(c.key, frame[:wechatXPlusSaltLen]...))
	out := make([]byte, len(frame)-wechatXPlusSaltLen)
	for i := range out {
		out[i] = frame[wechatXPlusSaltLen+i] ^ key[i%sha256.Size]
	}
	return out, true
}

type WeChatConn struct {
	net.Conn

	// payloadCodec is the XPlus layer applied after the WeChat header, or nil
	// when the server has no `obfs` password.
	payloadCodec *xplusCodec

	readMu sync.Mutex
	readBuf []byte
	// readLeft holds decoded plaintext that did not fit into the caller's
	// buffer. Dropping it would corrupt the QUIC byte stream, which reads in
	// small chunks and expects a stream-like conn.
	readLeft []byte

	writeMu  sync.Mutex
	writeBuf []byte

	snMu sync.Mutex
	sn   uint32
}

func NewWeChatConn(conn net.Conn, obfsPassword string) *WeChatConn {
	c := &WeChatConn{
		Conn:     conn,
		readBuf:  make([]byte, wechatMaxUDPSize),
		writeBuf: make([]byte, wechatMaxUDPSize),
	}
	if obfsPassword != "" {
		c.payloadCodec = newXPlusCodec([]byte(obfsPassword))
	}
	// hysteria v1.3.5 seeds with rand.Uint32() & 0xffff.
	if n, err := rand.Int(rand.Reader, big.NewInt(0x10000)); err == nil {
		c.sn = uint32(n.Uint64())
	}
	return c
}

func (c *WeChatConn) Read(p []byte) (n int, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	// Serve leftovers from the previous datagram first.
	if len(c.readLeft) > 0 {
		n = copy(p, c.readLeft)
		c.readLeft = c.readLeft[n:]
		if len(c.readLeft) == 0 {
			c.readLeft = nil
		}
		return n, nil
	}

	for {
		rn, rerr := c.Conn.Read(c.readBuf)
		if rerr != nil {
			return 0, rerr
		}
		if rn <= wechatHeaderLen {
			// Header-only or truncated datagram: not a usable QUIC packet.
			continue
		}
		payload := c.readBuf[wechatHeaderLen:rn]

		var out []byte
		if c.payloadCodec != nil {
			decoded, ok := c.payloadCodec.decode(payload)
			if !ok || len(decoded) == 0 {
				continue
			}
			out = decoded
		} else {
			out = payload
		}

		n = copy(p, out)
		if n < len(out) {
			// Keep the remainder for the next Read instead of truncating.
			c.readLeft = append([]byte(nil), out[n:]...)
		}
		return n, nil
	}
}

func (c *WeChatConn) Write(p []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	buf := c.writeBuf[:0]
	buf = append(buf, 0xa1, 0x08)

	c.snMu.Lock()
	sn := c.sn
	c.sn++
	c.snMu.Unlock()

	var snBytes [4]byte
	binary.BigEndian.PutUint32(snBytes[:], sn)
	buf = append(buf, snBytes[:]...)
	buf = append(buf, 0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30)

	if c.payloadCodec != nil {
		buf = append(buf, c.payloadCodec.encode(p)...)
	} else {
		buf = append(buf, p...)
	}

	if _, err = c.Conn.Write(buf); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Upstream unwraps to the real transport for buffer pooling helpers.
func (c *WeChatConn) Upstream() any {
	return c.Conn
}

var _ net.Conn = (*WeChatConn)(nil)
