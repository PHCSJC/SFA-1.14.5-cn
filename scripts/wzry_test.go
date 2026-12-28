package hysteria

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"
)

type packetPipeConn struct {
	net.Conn
	inCh  chan []byte
	outCh chan []byte
}

func newPacketPipePair() (*packetPipeConn, *packetPipeConn) {
	a2b := make(chan []byte, 64)
	b2a := make(chan []byte, 64)
	return &packetPipeConn{inCh: b2a, outCh: a2b}, &packetPipeConn{inCh: a2b, outCh: b2a}
}

func (p *packetPipeConn) Read(b []byte) (int, error) {
	pkt, ok := <-p.inCh
	if !ok {
		return 0, io.EOF
	}
	return copy(b, pkt), nil
}

func (p *packetPipeConn) Write(b []byte) (int, error) {
	cp := make([]byte, len(b))
	copy(cp, b)
	p.outCh <- cp
	return len(b), nil
}

func TestWzryUplinkHeaderFormat(t *testing.T) {
	rawCli, rawSrv := newPacketPipePair()
	cli := NewWzryConn(rawCli, "")

	payload := []byte("hello-wzry")
	if _, err := cli.Write(payload); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Write(payload); err != nil {
		t.Fatal(err)
	}

	p1 := <-rawSrv.inCh
	p2 := <-rawSrv.inCh
	if len(p1) != wzryUpHeaderLen+len(payload) {
		t.Fatalf("uplink wire len = %d, want %d", len(p1), wzryUpHeaderLen+len(payload))
	}
	if !bytes.Equal(p1[:4], []byte{0x00, 0x2d, 0xc1, 0x5b}) {
		t.Fatalf("uplink magic mismatch: %x", p1[:4])
	}
	if !bytes.Equal(p1[10:15], []byte{0xb7, 0x6a, 0x17, 0xf4, 0x00}) {
		t.Fatalf("uplink tag mismatch: %x", p1[10:15])
	}
	if p1[15] != 0x2f || p1[16] != 0x00 || p1[17] != 0x00 || p1[21] != 0x00 {
		t.Fatalf("uplink fixed fields mismatch: %x", p1[:wzryUpHeaderLen])
	}
	if !bytes.Equal(p1[18:21], p2[18:21]) {
		t.Fatalf("uplink sessionID changed within conn: %x vs %x", p1[18:21], p2[18:21])
	}
	seq1 := binary.LittleEndian.Uint16(p1[8:10])
	seq2 := binary.LittleEndian.Uint16(p2[8:10])
	if seq2 != seq1+1 {
		t.Fatalf("uplink seq did not increment: %d -> %d", seq1, seq2)
	}
	if bytes.Equal(p1[4:8], p2[4:8]) {
		t.Fatalf("uplink nonce unexpectedly identical: %x", p1[4:8])
	}
	if !bytes.Equal(p1[wzryUpHeaderLen:], payload) {
		t.Fatalf("uplink payload mismatch: %q", p1[wzryUpHeaderLen:])
	}
}

func TestWzryDownlinkXPlusAndShortPacketSkip(t *testing.T) {
	rawCli, rawSrv := newPacketPipePair()
	const key = "test-obfs-key"
	cli := NewWzryConn(rawCli, key)
	codec := newXPlusCodec([]byte(key))

	// Short packet (<= 14B) must be silently skipped.
	_, _ = rawSrv.Write([]byte("short-14-bytes"))
	// Too-short XPlus frame (header + <= 16B salt) must also be skipped.
	shortXP := append(make([]byte, wzryDownHeaderLen), make([]byte, wechatXPlusSaltLen)...)
	_, _ = rawSrv.Write(shortXP)

	want := bytes.Repeat([]byte{0x99}, 1157)
	enc, err := codec.encode(want)
	if err != nil {
		t.Fatal(err)
	}
	hdr := []byte{0x00, 0x0b, 0x00, 0x00, 0xaa, 0x02, 0x01, 0x00, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55}
	wire := append(hdr, enc...)
	_, _ = rawSrv.Write(wire)

	buf := make([]byte, 2048)
	n, err := cli.Read(buf)
	if err != nil {
		t.Fatalf("cli Read: %v", err)
	}
	if !bytes.Equal(buf[:n], want) {
		t.Fatalf("downlink roundtrip mismatch: got %d bytes, want %d", n, len(want))
	}

	// Short output buffer must return io.ErrShortBuffer rather than splitting datagram.
	_, _ = rawSrv.Write(wire)
	small := make([]byte, 16)
	if _, err := cli.Read(small); err != io.ErrShortBuffer {
		t.Fatalf("expected io.ErrShortBuffer, got %v", err)
	}
}

func TestWzryConcurrentWriteRace(t *testing.T) {
	rawCli, rawSrv := newPacketPipePair()
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 2048)
		for i := 0; i < 8*20; i++ {
			_, _ = rawSrv.Read(buf)
		}
	}()

	cli := NewWzryConn(rawCli, "race-key")
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			msg := []byte("concurrent-wzry-packet")
			for i := 0; i < 20; i++ {
				if _, err := cli.Write(msg); err != nil {
					t.Errorf("Write error: %v", err)
				}
			}
		}()
	}
	wg.Wait()
	<-done
}
