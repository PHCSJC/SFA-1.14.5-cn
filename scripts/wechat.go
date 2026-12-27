package hysteria

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync"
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
// On top of the header hysteria v1 optionally applies XPlus obfuscation to the
// payload only (never to the 13-byte header). Total outer overhead per
// datagram is:
//   - 13 bytes (wechat-video only)
//   - 29 bytes (wechat-video + XPlus 16-byte salt)
const (
	wechatHeaderLen  = 13
	wechatMaxUDPSize = 65535
)

// XPlus obfuscation, inlined so this file no longer depends on sing-quic's
// removed XPlusCodec API:
//
//	wire = salt(16 random bytes) || (payload XOR sha256(key || salt))
const wechatXPlusSaltLen = 16

type xplusCodec struct {
	key []byte
}

func newXPlusCodec(key []byte) *xplusCodec {
	return &xplusCodec{
		// Limit capacity to length so concurrent append calls cannot race.
		key: key[:len(key):len(key)],
	}
}

// encode prepends a CSPRNG random salt and XORs the payload with sha256(key||salt).
func (c *xplusCodec) encode(payload []byte) ([]byte, error) {
	out := make([]byte, wechatXPlusSaltLen+len(payload))
	salt := out[:wechatXPlusSaltLen]
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}

	hashIn := make([]byte, len(c.key)+wechatXPlusSaltLen)
	copy(hashIn, c.key)
	copy(hashIn[len(c.key):], salt)
	key := sha256.Sum256(hashIn)
	for i, b := range payload {
		out[wechatXPlusSaltLen+i] = b ^ key[i%sha256.Size]
	}
	return out, nil
}

// decode strips the salt and XORs the payload back.
// ok is false when the datagram is too short to be a valid XPlus frame.
func (c *xplusCodec) decode(frame []byte) ([]byte, bool) {
	if len(frame) <= wechatXPlusSaltLen {
		return nil, false
	}
	hashIn := make([]byte, len(c.key)+wechatXPlusSaltLen)
	copy(hashIn, c.key)
	copy(hashIn[len(c.key):], frame[:wechatXPlusSaltLen])
	key := sha256.Sum256(hashIn)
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

	readMu  sync.Mutex
	readBuf []byte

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

		// Preserve datagram boundaries: never split a single UDP packet across
		// two Read calls (which would corrupt QUIC framing).
		n = copy(p, out)
		if len(out) > len(p) {
			return n, io.ErrShortBuffer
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
		encoded, eerr := c.payloadCodec.encode(p)
		if eerr != nil {
			return 0, eerr
		}
		buf = append(buf, encoded...)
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
