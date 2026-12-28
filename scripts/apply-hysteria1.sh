#!/usr/bin/env bash
# Applies the hysteria v1 定制版 (wechat-video / wzry + protocol v5 + 0-RTT + Cauchy RS FEC) support.
#
# Matches PHCSJC/hysteria-1.3.5-0rtt:
#   1. `protocol: wechat-video` — 13-byte fake WeChat video header (+ optional 16B XPlus salt).
#   2. `protocol: wzry` — asymmetric 22B uplink / 14B downlink headers (+ optional 16B XPlus salt).
#   3. protocol version 5 — 0-RTT UDP session IDs (from v4) + systematic Cauchy RS
#      FEC framing around every QUIC datagram (v5).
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

echo "==> copying wechat.go, wzry.go, wzry_test.go, and fec.go"
cp "$HERE/wechat.go" "$SQ/hysteria/wechat.go"
cp "$HERE/wzry.go" "$SQ/hysteria/wzry.go"
cp "$HERE/wzry_test.go" "$SQ/hysteria/wzry_test.go"
cp "$HERE/fec.go" "$SQ/hysteria/fec.go"

echo "==> bumping hysteria v1 protocol version to 5"
sed -i 's/ProtocolVersion        = 3/ProtocolVersion        = 5/' "$SQ/hysteria/protocol.go"
grep -n 'ProtocolVersion        =' "$SQ/hysteria/protocol.go"

echo "==> adding UDPSessionID to clientRequest (protocol v4/v5 layout)"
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
	requestLen += 4 // udp session id (protocol v4/v5)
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

echo "==> wiring protocol selection, 0-RTT UDP, and v5 FEC into hysteria client"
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
			return NewWeChatConn(udpConn, c.xplusPassword), nil
		case "wzry":
			return NewWzryConn(udpConn, c.xplusPassword), nil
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

must("""	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
""",
"""	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	if options.Protocol == "wechat-video" || options.Protocol == "wzry" {
		// Reserve full outer overhead:
		//   wechat-video: 13B header (+ optional 16B XPlus salt = 29B)
		//   wzry:         22B uplink header (+ optional 16B XPlus salt = 38B)
		reserve := wechatHeaderLen
		if options.Protocol == "wzry" {
			reserve = wzryUpHeaderLen
		}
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

# Attach per-connection FEC encoder/decoder (protocolVersion 5)
must("""	conn := &clientQUICConnection{
		quicConn:    quicConn,
		rawConn:     rawConn,
		connDone:    make(chan struct{}),
		udpDisabled: !(quicConn.ConnectionState().SupportsDatagrams.Local && quicConn.ConnectionState().SupportsDatagrams.Remote),
		udpConnMap:  make(map[uint32]*udpPacketConn),
		closeIdle:   &c.closeIdle,
	}
""",
"""	conn := &clientQUICConnection{
		quicConn:    quicConn,
		rawConn:     rawConn,
		connDone:    make(chan struct{}),
		udpDisabled: !(quicConn.ConnectionState().SupportsDatagrams.Local && quicConn.ConnectionState().SupportsDatagrams.Remote),
		udpConnMap:  make(map[uint32]*udpPacketConn),
		closeIdle:   &c.closeIdle,
		fecEnc:      newFECEncoder(quicConn.SendDatagram),
	}
""",
     "init clientQUICConnection fecEnc")

must("""	udpConnMap  map[uint32]*udpPacketConn
	streams     int
	closeIdle   *atomic.Bool
}
""",
"""	udpConnMap  map[uint32]*udpPacketConn
	streams     int
	closeIdle   *atomic.Bool
	fecEnc      *fecEncoder
	fecDec      fecDecoder
}
""",
     "clientQUICConnection fec fields")

must("""func (c *clientQUICConnection) closeTransport() {
	_ = c.quicConn.CloseWithError(0, "")
	_ = c.rawConn.Close()
}
""",
"""func (c *clientQUICConnection) closeTransport() {
	if c.fecEnc != nil {
		c.fecEnc.Close()
	}
	_ = c.quicConn.CloseWithError(0, "")
	_ = c.rawConn.Close()
}
""",
     "close fecEnc on closeTransport")

# UDP: true 0-RTT session establishment + v5 FEC encoder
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

	var sessionID uint32
	var clientPacketConn *udpPacketConn
	clientPacketConn = newUDPPacketConnWithHeaderAndFEC(
		c.ctx, conn.quicConn, c.udpOuterHeaderLen(), conn.fecEnc, func() {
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
     "0-RTT ListenPacket with FEC")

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

func (c *Client) udpOuterHeaderLen() int {
	switch c.protocol {
	case "wechat-video":
		if c.xplusPassword != "" {
			return wechatHeaderLen + wechatXPlusSaltLen
		}
		return wechatHeaderLen
	case "wzry":
		if c.xplusPassword != "" {
			return wzryUpHeaderLen + wechatXPlusSaltLen
		}
		return wzryUpHeaderLen
	default:
		if c.xplusPassword != "" {
			return wechatXPlusSaltLen
		}
		return 0
	}
}

func (c *Client) nextUDPSessionID() uint32 {
	id := c.udpSessionSeq.Add(1)
	if id == 0 {
		id = c.udpSessionSeq.Add(1)
	}
	return id
}
""",
     "NewClient return + helpers")

open(path, "w").write(src)
print("client.go patched")
PY

echo "==> wiring v5 FEC decoder into client_packet.go"
python3 - "$SQ/hysteria/client_packet.go" <<'PY'
import sys

path = sys.argv[1]
src = open(path).read()

old = """func (c *Client) handleMessage(conn *clientQUICConnection, data []byte) error {
	message := allocMessage()
	err := decodeUDPMessage(message, data)
	if err != nil {
		message.releaseMessage()
		return E.Cause(err, "decode UDP message")
	}
	conn.handleUDPMessage(message)
	return nil
}"""

new = """func (c *Client) handleMessage(conn *clientQUICConnection, data []byte) error {
	for _, payload := range conn.fecDec.Feed(data) {
		message := allocMessage()
		err := decodeUDPMessage(message, payload)
		if err != nil {
			message.releaseMessage()
			// Ignore malformed/stale recovered frames instead of tearing down
			// the entire QUIC connection (matches hysteria-1.3.5-0rtt v5).
			continue
		}
		conn.handleUDPMessage(message)
	}
	return nil
}"""

if old not in src:
    raise SystemExit("FAIL: anchor not found: client_packet.go handleMessage")
open(path, "w").write(src.replace(old, new, 1))
print("client_packet.go patched")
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
"""func (s *serverSession[U]) udpOuterHeaderLen() int {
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

echo "==> wiring v5 FEC encoder and header budgets into packet.go"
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
	fecEnc          *fecEncoder
""",
     "udpPacketConn fields")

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
	return newUDPPacketConnWithHeaderAndFEC(ctx, quicConn, 0, nil, onDestroy)
}

func newUDPPacketConnWithHeader(ctx context.Context, quicConn *quic.Conn, outerHeader int, onDestroy func()) *udpPacketConn {
	return newUDPPacketConnWithHeaderAndFEC(ctx, quicConn, outerHeader, nil, onDestroy)
}

func newUDPPacketConnWithHeaderAndFEC(ctx context.Context, quicConn *quic.Conn, outerHeader int, fecEnc *fecEncoder, onDestroy func()) *udpPacketConn {
	ctx, cancel := context.WithCancelCause(ctx)
	const udpFragmentBase = 1150
	reserve := outerHeader
	if fecEnc != nil {
		reserve += fecMaxWireOverhead
	}
	udpMTU := udpFragmentBase - reserve
	if udpMTU < 64 {
		udpMTU = udpFragmentBase - fecMaxWireOverhead
	}
	if udpMTU < 64 {
		udpMTU = 64
	}
	return &udpPacketConn{
		ctx:          ctx,
		cancel:       cancel,
		quicConn:     quicConn,
		data:         make(chan *udpMessage, 64),
		udpMTU:       udpMTU,
		outerHeader:  outerHeader,
		fecEnc:       fecEnc,
		defragger:    newUDPDefragger(),
		onDestroy:    onDestroy,
		readDeadline: pipe.MakeDeadline(),
	}
}

func (c *udpPacketConn) safeFragBudget(maxDatagramPayloadSize int64) int {
	reserve := 3 + c.outerHeader
	if c.fecEnc != nil {
		reserve += fecMaxWireOverhead
	}
	budget := int(maxDatagramPayloadSize) - reserve
	if budget < 64 {
		budget = int(maxDatagramPayloadSize) - 3 - fecMaxWireOverhead
	}
	if budget < 64 {
		budget = 64
	}
	return budget
}
""",
     "newUDPPacketConnWithHeaderAndFEC + safeFragBudget")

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

must("""func (c *udpPacketConn) writePacket(message *udpMessage) error {
	buffer := message.pack()
	defer buffer.Release()
	return c.quicConn.SendDatagram(buffer.Bytes())
}""",
"""func (c *udpPacketConn) writePacket(message *udpMessage) error {
	buffer := message.pack()
	defer buffer.Release()
	if c.fecEnc != nil {
		return c.fecEnc.Send(buffer.Bytes())
	}
	return c.quicConn.SendDatagram(buffer.Bytes())
}""",
     "writePacket uses fecEnc")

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
        '\t// Supported: "wechat-video", "wzry". Empty keeps plain QUIC (Obfs only).\n'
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
