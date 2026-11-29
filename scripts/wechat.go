package hysteria

import (
	"crypto/rand"
	"encoding/binary"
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

type WeChatConn struct {
	net.Conn

	// payloadCodec is the XPlus layer applied after the WeChat header, or nil
	// when the server has no `obfs` password.
	payloadCodec *XPlusCodec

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
		c.payloadCodec = NewXPlusCodec([]byte(obfsPassword))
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
			decoded, ok := c.payloadCodec.Decode(payload, nil)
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
		var encoded []byte
		err = c.payloadCodec.Encode(p, func(datagram []byte) error {
			encoded = append(encoded[:0], datagram...)
			return nil
		})
		if err != nil {
			return 0, err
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
