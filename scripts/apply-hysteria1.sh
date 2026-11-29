#!/usr/bin/env bash
# Applies the hysteria v1 定制版 (wechat-video + protocol v4) support.
#
# Why this exists
# ---------------
# sing-box ships hysteria v1 outbound, but two things are missing for this
# deployment:
#
#   1. `protocol: wechat-video` — sing-quic has no WeChat video obfuscation
#      layer at all. Only XPlus (`obfs: <password>`) is implemented. A server
#      configured with `protocol: wechat-video` sends and expects every QUIC
#      datagram to carry a 13-byte fake WeChat video header, so a plain QUIC
#      handshake never gets a response: sing-box just logs
#      `timeout: no recent network activity`.
#
#   2. protocol version 4 — the server in use runs a patched hysteria v1.3.5
#      (UDP 0-RTT patch) which bumped the control-stream protocol version from
#      3 to 4 and added a UDPSessionID field to clientRequest. sing-quic pins
#      ProtocolVersion = 3, so the server answers `Application error 0x1
#      (remote): protocol error`.
#
# Both are required together; fixing one leaves the other failing.
#
# Usage: apply-hysteria1.sh <sing-quic-dir>
#
#   <sing-quic-dir> is a writable copy of the sing-quic module, e.g.
#     cp -a "$(go env GOMODCACHE)/github.com/sagernet/sing-quic@<ver>" ./sing-quic
#     chmod -R u+w ./sing-quic
#
# Then add to sing-box/go.mod:
#     replace github.com/sagernet/sing-quic => /path/to/sing-quic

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

# The 0-RTT patch bumped the version AND appended a field to clientRequest:
#
#	clientRequest {
#	    UDP          bool
#	    HostLen      uint16   (implicit, via struct tags upstream)
#	    Host         string
#	    Port         uint16
#	    UDPSessionID uint32   <- appended, so old offsets are unchanged
#	}
#
# Bumping ProtocolVersion alone is not enough: the server parses the request
# body with the v4 struct, reads 4 bytes past what we send, and either blocks on
# the stream or mis-parses the payload. The visible symptom is a tunnel that
# connects and forwards nothing.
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

# ReadClientRequest is the server-side helper; keep it in sync so the same
# package can parse what WriteClientRequest produces.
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
			// optional XPlus obfuscation applied to the payload behind it.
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

# Reserve room for the 13-byte WeChat header.
#
# quic-go sizes its UDP payload from the path MTU and knows nothing about the
# outer obfuscation layer. hysteria v1 has the same layering and the same
# constraint, but it caps the datagram at 1250 (protocol.MinInitialPacketSize)
# rather than letting PMTUD grow it. If sing-quic keeps its default sizing, the
# 13-byte header pushes each datagram past the MTU, the kernel fragments or drops
# it, and the observable symptom is a connection that *opens* (QUIC handshake
# completes on small packets) but whose TLS stream stalls — pages stay blank
# while `outbound/hysteria` logs look healthy.
#
# So when the protocol adds a header, force InitialPacketSize down by exactly
# that much and pin it, instead of trusting PMTUD to discover a safe size.
must("""	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
""",
"""	qtls.ApplyQUICOptions(quicConfig, options.QUICOptions)
	if options.Protocol == "wechat-video" {
		// Leave room for the 13-byte WeChat video header on every datagram.
		// 1250 is quic-go's protocol.MinInitialPacketSize; subtracting the
		// header keeps the on-wire datagram under the usual 1280 IPv6 minimum
		// MTU so it never needs fragmentation.
		const wechatHeaderReserve = wechatHeaderLen
		const basePacketSize = 1250
		safe := basePacketSize - wechatHeaderReserve
		if quicConfig.InitialPacketSize == 0 || quicConfig.InitialPacketSize > uint16(safe) {
			quicConfig.InitialPacketSize = uint16(safe)
		}
		quicConfig.DisablePathMTUDiscovery = true
	}
""",
     "wechat MTU reserve")

# UDP session id: allocate it locally and send it inside the request instead of
# waiting one RTT for the server to hand one back. This is the client half of
# the server-side 0-RTT patch, which reads clientRequest.UDPSessionID whenever
# it is non-zero and only falls back to a server-assigned id when it is 0.
must("""	buffer := WriteClientRequest(ClientRequest{
		UDP:  true,
		Host: destination.AddrString(),
		Port: destination.Port,
	}, nil)
""",
"""	buffer := WriteClientRequest(ClientRequest{
		UDP:          true,
		Host:         destination.AddrString(),
		Port:         destination.Port,
		UDPSessionID: c.nextUDPSessionID(),
	}, nil)
""",
     "UDP request session id")

# Random start, then ++ per session, exactly like the patched hysteria client
# (id := atomic.AddUint32(&c.nextUDPSessionID, 1)). Starting from a random base
# keeps ids from colliding with a previous run against the same server.
must("""type Client struct {
	ctx           context.Context
""",
"""type Client struct {
	ctx           context.Context
	udpSessionSeq atomic.Uint32
""",
     "Client session counter field")

# The counter needs math/rand for the random starting value. client.go already
# imports "sync/atomic" for closeIdle, so only the rand import is new.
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

# Close the literal change and seed the counter before returning.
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
     "NewClient return + helper")

open(path, "w").write(src)
print("client.go patched")
PY

echo "==> patching sing-box option + outbound for the protocol field"
python3 - "$HERE" <<'PY'
import sys, os, glob

here = sys.argv[1]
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
# NOTE: do not verify the build from inside this script.
#
# The verify has to happen *after* the caller adds
#     replace github.com/sagernet/sing-quic => <patched dir>
# to sing-box/go.mod. If it runs here, the caller has not wired the replace yet,
# so `go build` resolves sing-quic from the module cache (unpatched) and fails
# with:
#     unknown field Protocol in struct literal of type
#       "github.com/sagernet/sing-quic/hysteria".ClientOptions
# The workflow runs `go build -tags with_gvisor,with_quic ./protocol/hysteria/...`
# itself after installing the replace directive.
