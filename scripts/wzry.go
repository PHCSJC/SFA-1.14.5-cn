package hysteria

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"sync"
)

// Asymmetric UDP obfuscation headers for `protocol: wzry`, matching
// PHCSJC/hysteria-1.3.5-0rtt core/pktconns/wzry/obfs.go byte-for-byte.
//
// Uplink (Client -> Server, 22 bytes):
//
//	[0..3]   00 2d c1 5b      fixed protocol magic
//	[4..7]   nonce (4B)       per-packet random bytes
//	[8..9]   upSeq (uint16LE) rolling counter starting random
//	[10..14] b7 6a 17 f4 00   fixed protocol tag
//	[15]     0x2f             dominant uplink packet type
//	[16..17] 00 00            reserved/flags
//	[18..20] sessionID (3B)   per-connection random ID
//	[21]     0x00             terminator
//
// Downlink (Server -> Client, 14 bytes):
//
//	[0..3]   00 0b 00 00      dominant downlink header
//	[4]      nonce (1B)       per-packet random byte
//	[5]      dnTick (uint8)   increments by 2 per packet
//	[6..7]   dnSeq (uint16LE) increments by 1 per packet
//	[8]      0x01             dominant flag
//	[9..13]  sessionTok (5B)  per-listener random token
//
// When `obfs` is configured, XPlus is applied to the payload only (never to the
// wzry header), reusing the inlined xplusCodec from wechat.go. Total outer
// overhead per datagram:
//   - Client -> Server: 22 bytes (plain), 38 bytes (with 16B XPlus salt)
//   - Server -> Client: 14 bytes (plain), 30 bytes (with 16B XPlus salt)
const (
	wzryUpHeaderLen   = 22
	wzryDownHeaderLen = 14
	wzryMaxUDPSize    = 65535
)

type WzryConn struct {
	net.Conn

	payloadCodec *xplusCodec

	readMu  sync.Mutex
	readBuf []byte

	writeMu  sync.Mutex
	writeBuf []byte

	upSeq    uint16
	upSessID [3]byte
}

func NewWzryConn(conn net.Conn, obfsPassword string) *WzryConn {
	c := &WzryConn{
		Conn:     conn,
		readBuf:  make([]byte, wzryMaxUDPSize),
		writeBuf: make([]byte, wzryMaxUDPSize),
	}
	if obfsPassword != "" {
		c.payloadCodec = newXPlusCodec([]byte(obfsPassword))
	}
	var seqBuf [2]byte
	if _, err := rand.Read(seqBuf[:]); err == nil {
		c.upSeq = binary.LittleEndian.Uint16(seqBuf[:])
	}
	_, _ = rand.Read(c.upSessID[:])
	return c
}

func (c *WzryConn) Read(p []byte) (n int, err error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		rn, rerr := c.Conn.Read(c.readBuf)
		if rerr != nil {
			return 0, rerr
		}
		if rn <= wzryDownHeaderLen {
			// Header-only or truncated datagram: not a usable QUIC packet.
			continue
		}
		payload := c.readBuf[wzryDownHeaderLen:rn]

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

func (c *WzryConn) Write(p []byte) (n int, err error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	buf := c.writeBuf[:wzryUpHeaderLen]
	buf[0] = 0x00
	buf[1] = 0x2d
	buf[2] = 0xc1
	buf[3] = 0x5b
	if _, err = rand.Read(buf[4:8]); err != nil {
		return 0, err
	}
	binary.LittleEndian.PutUint16(buf[8:10], c.upSeq)
	c.upSeq++
	buf[10] = 0xb7
	buf[11] = 0x6a
	buf[12] = 0x17
	buf[13] = 0xf4
	buf[14] = 0x00
	buf[15] = 0x2f
	buf[16] = 0x00
	buf[17] = 0x00
	buf[18] = c.upSessID[0]
	buf[19] = c.upSessID[1]
	buf[20] = c.upSessID[2]
	buf[21] = 0x00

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
func (c *WzryConn) Upstream() any {
	return c.Conn
}

var _ net.Conn = (*WzryConn)(nil)
