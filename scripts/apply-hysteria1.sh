#!/usr/bin/env bash
# Applies the hysteria v1 定制版 (wechat-video + protocol v4) support.
#
# Why this exists
# ---------------
# sing-box ships hysteria v1 outbound, but two things are missing for this
# deployment:
#
#   1. `protocol: wechat-video` — sing-quic has no WeChat video obfuscation
#      layer at all. Only XPlus (`obfs: <password>`) is implemented.
#   2. protocol version 4 — the server in use runs a patched hysteria v1.3.5
#      (UDP 0-RTT patch) which bumped the control-stream protocol version from
#      3 to 4 and added a UDPSessionID field to clientRequest.
#
# Usage: apply-hysteria1.sh <sing-quic-dir>

set -euo pipefail

SQ="${1:-}"
if [ -z "$SQ" ]; then
  echo "usage: $0 <sing-quic-dir>" >&2
  exit 2
fi
if [ ! -d "$SQ/hysteria" ]; then
  echo "error: $SQ/hysteria not found" >&2
  exit 2
fi

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> copying wechat.go"
cp "$HERE/wechat.go" "$SQ/hysteria/wechat.go"

echo "==> bumping hysteria v1 protocol version to 4"
sed -i 's/ProtocolVersion        = 3/ProtocolVersion        = 4/' "$SQ/hysteria/protocol.go"
grep -n 'ProtocolVersion        =' "$SQ/hysteria/protocol.go"

echo "==> adding UDPSessionID to clientRequest (protocol v4 layout)"
python3 - "$SQ/hysteria/protocol.go" <<'PY'
import sys

path = sys.argv[1]
src = open(path).read()

def must(old, new, tag):
    global src
    if old not in src:
        raise SystemExit("FAIL: anchor not found: " + tag)
    src = src.replace(old, new, 1)

must("""type ClientRequest struct {
	UDP  bool
	Host string
	Port uint16
}
""",
"""type ClientRequest struct {
	UDP  bool
	Host string
	Port uint16
	// UDPSessionID is set by the client so the first datagram of a session can
	// be sent without waiting a round trip for the server to assign an id.
	// Zero keeps the old behaviour (server assigns).
	UDPSessionID uint32
}
""",
     "ClientRequest struct")

must("""	requestLen += 1 // udp
	requestLen += 2 // host len
	requestLen += len(request.Host)
	requestLen += 2 // port
""",
"""	requestLen += 1 // udp
	requestLen += 2 // host len
	requestLen += len(request.Host)
	requestLen += 2 // port
	requestLen += 4 // udp session id (protocol v4)
""",
     "WriteClientRequest length")

must("""		binary.Write(buffer, binary.BigEndian, uint16(len(request.Host))),
		common.Error(buffer.WriteString(request.Host)),
		binary.Write(buffer, binary.BigEndian, request.Port),
		common.Error(buffer.Write(payload)),
""",
"""		binary.Write(buffer, binary.BigEndian, uint16(len(request.Host))),
		common.Error(buffer.WriteString(request.Host)),
		binary.Write(buffer, binary.BigEndian, request.Port),
		binary.Write(buffer, binary.BigEndian, request.UDPSessionID),
		common.Error(buffer.Write(payload)),
""",
     "WriteClientRequest body")

must("""	err = binary.Read(stream, binary.BigEndian, &clientRequest.Port)
	if err != nil {
		return nil, err
	}
	return &clientRequest, nil
}
""",
"""	err = binary.Read(stream, binary.BigEndian, &clientRequest.Port)
	if err != nil {
		return nil, err
	}
	err = binary.Read(stream, binary.BigEndian, &clientRequest.UDPSessionID)
	if err != nil {
		return nil, err
	}
	return &clientRequest, nil
}
""",
     "ReadClientRequest body")

open(path, "w").write(src)
print("protocol.go patched")
PY

echo "==> wiring protocol selection into hysteria client"
python3 - "$SQ/hysteria/client.go" <<'PY'
import sys

path = sys.argv[1]
src = open(path).read()

def must(old, new, tag):
    global src
    if old not in src:
        raise SystemExit("FAIL: anchor not found: " + tag)
    src = src.replace(old, new, 1)

must("\tXPlusPassword string\n\tPassword      string\n",
     "\tXPlusPassword string\n\tProtocol      string\n\tPassword      string\n",
     "ClientOptions.Protocol")

must("\txplusPassword string\n\tpassword      string\n",
     "\txplusPassword string\n\tprotocol      string\n\tpassword      string\n",
     "Client.protocol")

must("\t\txplusPassword: options.XPlusPassword,\n\t\tpassword:      options.Password,\n",
     "\t\txplusPassword: options.XPlusPassword,\n\t\tprotocol:      options.Protocol,\n\t\tpassword:      options.Password,\n",
     "NewClient assignment")

must("""		if c.xplusPassword == "" {
			return udpConn, nil
		}
		return NewXPlusClientConn(udpConn, []byte(c.xplusPassword)), nil
""",
"""		switch c.protocol {
		case "wechat-video":
			// hysteria v1 wechat-video: 13-byte fake WeChat video header, with
			// optional XPlus obfuscation (16-byte salt) applied behind it.
			return NewWeChatConn(udpConn, c.xplusPassword), nil
		case "faketcp":
			return nil, E.New("hysteria v1 faketcp is not supported on this build")
		default:
			if c.xplusPassword == "" {
				return udpConn, nil
			}
			return NewXPlusClientConn(udpConn, []byte(c.xplusPassword)), nil
		}
""",
     "dialFunc switch")

# Reserve room for the outer obfuscation overhead on every datagram:
#   - wechat-video only:        13 bytes
#   - wechat-video + XPlus:     13 + 16 = 29 bytes
# Subtracting the full overhead keeps the wire datagram inside the 1280 IPv6
# minimum MTU budget (1250 - 29 = 1221, plus 29 outer + 28 IPv4/UDP = 1278 <= 1280).
must("""	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
""",
"""	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	if options.Protocol == "wechat-video" {
		reserve := wechatHeaderLen
		if options.XPlusPassword != "" {
			reserve += wechatXPlusSaltLen
		}
		const basePacketSize = 1250
		safe := basePacketSize - reserve
		if quicConfig.InitialPacketSize == 0 || quicConfig.InitialPacketSize > uint16(safe) {
			quicConfig.InitialPacketSize = uint16(safe)
		}
		quicConfig.DisablePathMTUDiscovery = true
	}
""",
     "wechat MTU reserve")

# UDP: true 0-RTT session establishment, modelled on hysteria2.
must("""	conn, err := c.offerWithStream(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.releaseStream(false)
	if conn.udpDisabled {
		return nil, E.New("UDP disabled by server")
	}
	stream, err := conn.quicConn.OpenStream()
	if err != nil {
		return nil, err
	}
	buffer := WriteClientRequest(ClientRequest{
		UDP:  true,
		Host: destination.AddrString(),
		Port: destination.Port,
	}, nil)
	_, err = stream.Write(buffer.Bytes())
	buffer.Release()
	if err != nil {
		stream.Close()
		return nil, err
	}
	response, err := ReadServerResponse(stream)
	if err != nil {
		stream.Close()
		return nil, err
	}
	if !response.OK {
		stream.Close()
		return nil, E.New("remote error: ", response.Message)
	}
	clientPacketConn := newUDPPacketConn(c.ctx, conn.quicConn, func() {
		stream.CancelRead(0)
		stream.Close()
		conn.releaseUDPSession(response.UDPSessionID)
	})
	conn.access.Lock()
	select {
	case <-conn.connDone:
		conn.access.Unlock()
		stream.Close()
		return nil, E.Errors(conn.connErr, os.ErrClosed)
	default:
	}
	if debug.Enabled {
		if _, connExists := conn.udpConnMap[response.UDPSessionID]; connExists {
			conn.access.Unlock()
			stream.Close()
			return nil, E.New("udp session id duplicated")
		}
	}
	conn.udpConnMap[response.UDPSessionID] = clientPacketConn
	conn.access.Unlock()
	clientPacketConn.sessionID = response.UDPSessionID
	go func() {
		holdBuffer := make([]byte, 1024)
		for {
			_, hErr := stream.Read(holdBuffer)
			if hErr != nil {
				break
			}
		}
		clientPacketConn.closeWithError(E.Cause(net.ErrClosed, "hold stream closed"))
	}()
	return clientPacketConn, nil
}
""",
"""	conn, err := c.offerWithStream(ctx)
	if err != nil {
		return nil, err
	}
	// Released exactly once (from PacketConn cleanup or an early-return path),
	// never via defer, because 0-RTT returns while the session and its response
	// goroutine are still alive. Using atomic.Bool guarantees safety against
	// concurrent callers.
	var streamReleased atomic.Bool
	releaseStreamOnce := func() {
		if streamReleased.CompareAndSwap(false, true) {
			conn.releaseStream(false)
		}
	}
	if conn.udpDisabled {
		releaseStreamOnce()
		return nil, E.New("UDP disabled by server")
	}
	stream, err := conn.quicConn.OpenStream()
	if err != nil {
		releaseStreamOnce()
		return nil, err
	}

	// Reserve a unique non-zero session ID and register the PacketConn BEFORE
	// sending the request so a fast server reply or wraparound collision cannot
	// race or silently overwrite an active session.
	var sessionID uint32
	var clientPacketConn *udpPacketConn
	clientPacketConn = newUDPPacketConnWithHeader(
		c.ctx, conn.quicConn, c.udpOuterHeaderLen(), func() {
			stream.CancelRead(0)
			stream.Close()
			conn.releaseUDPSession(sessionID)
			releaseStreamOnce()
		})

	conn.access.Lock()
	select {
	case <-conn.connDone:
		conn.access.Unlock()
		stream.CancelRead(0)
		stream.Close()
		clientPacketConn.cancel(E.Errors(conn.connErr, os.ErrClosed))
		releaseStreamOnce()
		return nil, E.Errors(conn.connErr, os.ErrClosed)
	default:
	}
	for {
		cand := c.nextUDPSessionID()
		if _, exists := conn.udpConnMap[cand]; !exists {
			sessionID = cand
			break
		}
	}
	clientPacketConn.sessionID = sessionID
	conn.udpConnMap[sessionID] = clientPacketConn
	conn.access.Unlock()

	buffer := WriteClientRequest(ClientRequest{
		UDP:          true,
		Host:         destination.AddrString(),
		Port:         destination.Port,
		UDPSessionID: sessionID,
	}, nil)
	_, err = stream.Write(buffer.Bytes())
	buffer.Release()
	if err != nil {
		clientPacketConn.closeWithError(err)
		return nil, err
	}

	// Read serverResponse in the background purely for error reporting.
	go func() {
		response, rErr := ReadServerResponse(stream)
		if rErr != nil {
			clientPacketConn.closeWithError(E.Cause(rErr, "read server response"))
			return
		}
		if !response.OK {
			clientPacketConn.closeWithError(E.New("remote error: ", response.Message))
			return
		}
		if response.UDPSessionID != sessionID {
			clientPacketConn.closeWithError(E.New(
				"udp session id mismatch: asked ", sessionID,
				", server used ", response.UDPSessionID))
			return
		}
		holdBuffer := make([]byte, 1024)
		for {
			_, hErr := stream.Read(holdBuffer)
			if hErr != nil {
				break
			}
		}
		clientPacketConn.closeWithError(E.Cause(net.ErrClosed, "hold stream closed"))
	}()
	return clientPacketConn, nil
}
""",
     "0-RTT ListenPacket")

must("""	"github.com/sagernet/sing/common/debug"
""",
"",
     "drop debug import")

must("""type Client struct {
	ctx           context.Context
""",
"""type Client struct {
	ctx           context.Context
	udpSessionSeq atomic.Uint32
""",
     "Client session counter field")

must("""	"runtime"
""",
"""	"math/rand"
	"runtime"
""",
     "rand import")

must("""	return &Client{
		ctx:           options.Context,
""",
"""	client := &Client{
		ctx:           options.Context,
""",
     "NewClient literal start")

must("""		udpDisabled:   options.UDPDisabled,
	}, nil
}
""",
"""		udpDisabled:   options.UDPDisabled,
	}
	if seed := rand.Uint32(); seed != 0 {
		client.udpSessionSeq.Store(seed)
	}
	return client, nil
}

// udpOuterHeaderLen reports how many bytes the packet obfuscation layer adds in
// front of every datagram (WeChat header + optional XPlus salt), so the UDP
// fragment budget can reserve all of them.
func (c *Client) udpOuterHeaderLen() int {
	switch c.protocol {
	case "wechat-video":
		if c.xplusPassword != "" {
			return wechatHeaderLen + wechatXPlusSaltLen
		}
		return wechatHeaderLen
	default:
		if c.xplusPassword != "" {
			return wechatXPlusSaltLen
		}
		return 0
	}
}

// nextUDPSessionID hands out the id carried in each new UDP session request.
func (c *Client) nextUDPSessionID() uint32 {
	id := c.udpSessionSeq.Add(1)
	if id == 0 {
		// 0 means "server assigns it" in the patched protocol; skip it.
		id = c.udpSessionSeq.Add(1)
	}
	return id
}
""",
     "NewClient return + helpers")

open(path, "w").write(src)
print("client.go patched")
PY

echo "==> reserving outer header in UDP fragment budget (service.go)"
python3 - "$SQ/hysteria/service.go" <<'PY'
import sys

path = sys.argv[1]
src = open(path).read()

def must(old, new, tag):
    global src
    if old not in src:
        raise SystemExit("FAIL: anchor not found: " + tag)
    src = src.replace(old, new, 1)

must("""		udpConn := newUDPPacketConn(ctx, s.quicConn, func() {
""",
"""		udpConn := newUDPPacketConnWithHeader(ctx, s.quicConn, s.udpOuterHeaderLen(), func() {
""",
     "server passes outer header")

must("""func (s *serverSession[U]) handleStream(stream *quic.Stream) error {
""",
"""// udpOuterHeaderLen reports the bytes the packet obfuscation layer prepends.
func (s *serverSession[U]) udpOuterHeaderLen() int {
	if s.xplusPassword != "" {
		return wechatXPlusSaltLen
	}
	return 0
}

func (s *serverSession[U]) handleStream(stream *quic.Stream) error {
""",
     "server udpOuterHeaderLen helper")

open(path, "w").write(src)
print("service.go patched")
PY

echo "==> reserving outer header in UDP fragment budget + DatagramTooLarge fallback (packet.go)"
python3 - "$SQ/hysteria/packet.go" <<'PY'
import sys

path = sys.argv[1]
src = open(path).read()

def must(old, new, tag):
    global src
    if old not in src:
        raise SystemExit("FAIL: anchor not found: " + tag)
    src = src.replace(old, new, 1)

must("""	udpMTU          int
""",
"""	udpMTU          int
	outerHeader     int
""",
     "udpPacketConn.outerHeader field")

must("""func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, onDestroy func()) *udpPacketConn {
	ctx, cancel := context.WithCancelCause(ctx)
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		udpMTU:       1200 - 3,
		defragger:    newUDPDefragger(),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}
""",
"""func newUDPPacketConn(ctx context.Context, quicConn *quic.Conn, onDestroy func()) *udpPacketConn {
	return newUDPPacketConnWithHeader(ctx, quicConn, 0, onDestroy)
}

func newUDPPacketConnWithHeader(ctx context.Context, quicConn *quic.Conn, outerHeader int, onDestroy func()) *udpPacketConn {
	ctx, cancel := context.WithCancelCause(ctx)
	const udpFragmentBase = 1150
	udpMTU := udpFragmentBase - outerHeader
	if udpMTU < 64 {
		udpMTU = udpFragmentBase
	}
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		udpMTU:       udpMTU,
		outerHeader:  outerHeader,
		defragger:    newUDPDefragger(),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) safeFragBudget(maxDatagramPayloadSize int64) int {
	budget := int(maxDatagramPayloadSize) - 3 - c.outerHeader
	if budget < 64 {
		return int(maxDatagramPayloadSize) - 3
	}
	return budget
}
""",
     "udpMTU header reserve + safeFragBudget")

must("""	var tooLargeErr *quic.DatagramTooLargeError
	if !errors.As(err, &tooLargeErr) || int(tooLargeErr.MaxDatagramPayloadSize-3) <= message.headerSize() {
		return err
	}
	return c.writePackets(fragUDPMessage(message, int(tooLargeErr.MaxDatagramPayloadSize-3)))
""",
"""	var tooLargeErr *quic.DatagramTooLargeError
	if !errors.As(err, &tooLargeErr) {
		return err
	}
	fragBudget := c.safeFragBudget(tooLargeErr.MaxDatagramPayloadSize)
	if fragBudget <= message.headerSize() {
		return err
	}
	return c.writePackets(fragUDPMessage(message, fragBudget))
""",
     "WritePacket DatagramTooLarge fallback")

must("""	var tooLargeErr *quic.DatagramTooLargeError
	if !errors.As(err, &tooLargeErr) || int(tooLargeErr.MaxDatagramPayloadSize-3) <= message.headerSize() {
		return
	}
	err = c.writePackets(fragUDPMessage(message, int(tooLargeErr.MaxDatagramPayloadSize-3)))
""",
"""	var tooLargeErr *quic.DatagramTooLargeError
	if !errors.As(err, &tooLargeErr) {
		return
	}
	fragBudget := c.safeFragBudget(tooLargeErr.MaxDatagramPayloadSize)
	if fragBudget <= message.headerSize() {
		return
	}
	err = c.writePackets(fragUDPMessage(message, fragBudget))
""",
     "WriteTo DatagramTooLarge fallback")

open(path, "w").write(src)
print("packet.go patched")
PY

echo "==> patching sing-box option + outbound for the protocol field"
python3 - "$HERE" <<'PY'
import sys, os

candidates = [os.environ.get("SING_BOX_DIR", ""), "sing-box", "../sing-box"]
sb = None
for cand in candidates:
    if cand and os.path.isfile(os.path.join(cand, "option", "hysteria.go")):
        sb = cand
        break
if sb is None:
    raise SystemExit("FAIL: cannot locate sing-box source tree (set SING_BOX_DIR)")

opt_path = os.path.join(sb, "option", "hysteria.go")
src = open(opt_path).read()
anchor = ('\tObfs        string                          `json:"obfs,omitempty"`\n'
          '\tAuth        []byte                          `json:"auth,omitempty"`\n')
if "Protocol    string" not in src:
    if anchor not in src:
        raise SystemExit("FAIL: option anchor missing")
    src = src.replace(anchor,
        '\tObfs        string                          `json:"obfs,omitempty"`\n'
        '\t// Protocol selects the hysteria v1 packet obfuscation layer.\n'
        '\t// Supported: "wechat-video". Empty keeps plain QUIC (Obfs only).\n'
        '\tProtocol    string                          `json:"protocol,omitempty"`\n'
        '\tAuth        []byte                          `json:"auth,omitempty"`\n', 1)
    open(opt_path, "w").write(src)
    print("option/hysteria.go patched")
else:
    print("option/hysteria.go already patched")

ob_path = os.path.join(sb, "protocol", "hysteria", "outbound.go")
src = open(ob_path).read()
if "Protocol:      options.Protocol" not in src:
    anc = "\t\tXPlusPassword: options.Obfs,\n"
    if anc not in src:
        raise SystemExit("FAIL: outbound anchor missing")
    src = src.replace(anc, anc + "\t\tProtocol:      options.Protocol,\n", 1)
    open(ob_path, "w").write(src)
    print("protocol/hysteria/outbound.go patched")
else:
    print("outbound.go already patched")
PY

echo "==> done"
