package hysteria

import (
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
)

// Datagram wire layout for custom hysteria v1 protocolVersion 5, matching
// PHCSJC/hysteria-1.3.5-0rtt core/cs/fec.go byte-for-byte.
//
// Data shard (sent immediately, zero buffering delay):
//   [0]    type = fecTypeData (0x01)
//   [1:3]  groupID (uint16 BE)
//   [3]    shardIdx (uint8, 0..K-1)
//   [4:6]  origLen (uint16 BE)  -- included in RS protection
//   [6:]   payload (origLen bytes)
//
// Parity shard (emitted once group fills or on flush timer):
//   [0]    type = fecTypeParity (0x02)
//   [1:3]  groupID (uint16 BE)
//   [3]    shardIdx (uint8, K..K+M-1)
//   [4]    dataShards K (uint8, 1..fecMaxDataShards)
//   [5]    parityShards M (uint8, 1..fecMaxParityShards)
//   [6:8]  shardLen (uint16 BE, max(origLen+2) in group)
//   [8:]   RS parity bytes (shardLen bytes)

const (
	fecTypeData   byte = 0x01
	fecTypeParity byte = 0x02

	fecDataHeaderSize   = 6
	fecParityHeaderSize = 8
	fecLenPrefixSize    = 2
	// Parity packets carry fecParityHeaderSize plus the RS-protected 2-byte origLen prefix.
	fecMaxWireOverhead = fecParityHeaderSize + fecLenPrefixSize

	fecMaxDataShards   = 8
	fecMaxParityShards = 2
	fecFlushDelay      = 8 * time.Millisecond
	fecSmallPktDupMax  = 300 // single-packet idle group <= 300B gets 1 parity (= duplicate)

	fecMaxGroups = 128
	fecGroupTTL  = 2 * time.Second

	quicMaxDatagramFramePayload = 1197
)

// --- GF(2^8) arithmetic (primitive polynomial 0x11D) ---

var (
	gfExp      [512]byte
	gfLog      [256]byte
	gfMulTable [256][256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
	for a := 1; a < 256; a++ {
		for b := 1; b < 256; b++ {
			gfMulTable[a][b] = gfExp[int(gfLog[a])+int(gfLog[b])]
		}
	}
}

func gfInv(a byte) byte {
	if a == 0 {
		panic("gfInv(0)")
	}
	return gfExp[255-int(gfLog[a])]
}

func cauchyCoeff(parityIdx, dataIdx, parityCount int) byte {
	x := byte(parityIdx)
	y := byte(parityCount + dataIdx)
	return gfInv(x ^ y)
}

func mulAddSlice(dst, src []byte, coeff byte) {
	if coeff == 0 {
		return
	}
	if coeff == 1 {
		for i := range src {
			dst[i] ^= src[i]
		}
		return
	}
	tbl := &gfMulTable[coeff]
	for i, b := range src {
		dst[i] ^= tbl[b]
	}
}

func invertMatrixGF(m [][]byte) ([][]byte, bool) {
	n := len(m)
	inv := make([][]byte, n)
	work := make([][]byte, n)
	for i := 0; i < n; i++ {
		inv[i] = make([]byte, n)
		inv[i][i] = 1
		work[i] = make([]byte, n)
		copy(work[i], m[i])
	}
	for col := 0; col < n; col++ {
		pivot := -1
		for row := col; row < n; row++ {
			if work[row][col] != 0 {
				pivot = row
				break
			}
		}
		if pivot == -1 {
			return nil, false
		}
		if pivot != col {
			work[col], work[pivot] = work[pivot], work[col]
			inv[col], inv[pivot] = inv[pivot], inv[col]
		}
		scale := gfInv(work[col][col])
		if scale != 1 {
			tbl := &gfMulTable[scale]
			for j := 0; j < n; j++ {
				work[col][j] = tbl[work[col][j]]
				inv[col][j] = tbl[inv[col][j]]
			}
		}
		for row := 0; row < n; row++ {
			if row == col || work[row][col] == 0 {
				continue
			}
			f := work[row][col]
			mulAddSlice(work[row], work[col], f)
			mulAddSlice(inv[row], inv[col], f)
		}
	}
	return inv, true
}

func chooseParityCount(dataCount, maxOrigLen int) int {
	switch {
	case dataCount <= 0:
		return 0
	case dataCount == 1:
		if maxOrigLen <= fecSmallPktDupMax {
			return 1
		}
		return 0
	case dataCount <= 4:
		return 1
	default:
		return fecMaxParityShards
	}
}

func encodeParityShards(groupID uint16, shards [][]byte, maxShardLen, parityCount int) [][]byte {
	k := len(shards)
	if k == 0 || parityCount <= 0 {
		return nil
	}
	out := make([][]byte, parityCount)
	for p := 0; p < parityCount; p++ {
		pkt := make([]byte, fecParityHeaderSize+maxShardLen)
		pkt[0] = fecTypeParity
		binary.BigEndian.PutUint16(pkt[1:3], groupID)
		pkt[3] = byte(k + p)
		pkt[4] = byte(k)
		pkt[5] = byte(parityCount)
		binary.BigEndian.PutUint16(pkt[6:8], uint16(maxShardLen))
		body := pkt[fecParityHeaderSize:]
		for j := 0; j < k; j++ {
			mulAddSlice(body, shards[j], cauchyCoeff(p, j, parityCount))
		}
		out[p] = pkt
	}
	return out
}

// --- FEC Encoder ---

type fecEncoder struct {
	sendFunc func([]byte) error

	mu          sync.Mutex
	closed      bool
	groupID     uint16
	shards      [][]byte // each element is [origLen:2][payload]
	maxShardLen int
	timer       *time.Timer
}

func newFECEncoder(sendFunc func([]byte) error) *fecEncoder {
	return &fecEncoder{sendFunc: sendFunc}
}

func (e *fecEncoder) Send(payload []byte) error {
	origLen := len(payload)
	if origLen > 0xFFFF-fecLenPrefixSize {
		return &quic.DatagramTooLargeError{MaxDatagramPayloadSize: quicMaxDatagramFramePayload}
	}
	shardLen := fecLenPrefixSize + origLen
	pkt := make([]byte, fecDataHeaderSize+origLen)
	pkt[0] = fecTypeData
	binary.BigEndian.PutUint16(pkt[4:6], uint16(origLen))
	copy(pkt[fecDataHeaderSize:], payload)

	var (
		flushGID    uint16
		flushShards [][]byte
		flushMaxLen int
		flushParCnt int
		shouldFlush bool
	)

	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return net.ErrClosed
	}
	gid := e.groupID
	idx := len(e.shards)
	binary.BigEndian.PutUint16(pkt[1:3], gid)
	pkt[3] = byte(idx)

	shardCopy := make([]byte, shardLen)
	copy(shardCopy, pkt[4:])
	e.shards = append(e.shards, shardCopy)
	if shardLen > e.maxShardLen {
		e.maxShardLen = shardLen
	}

	if idx == 0 {
		if e.timer != nil {
			e.timer.Stop()
		}
		e.timer = time.AfterFunc(fecFlushDelay, func() {
			e.flushGroup(gid)
		})
	}
	if len(e.shards) >= fecMaxDataShards {
		if e.timer != nil {
			e.timer.Stop()
			e.timer = nil
		}
		flushGID = e.groupID
		flushShards = e.shards
		flushMaxLen = e.maxShardLen
		flushParCnt = chooseParityCount(len(flushShards), flushMaxLen-fecLenPrefixSize)
		e.groupID++
		e.shards = nil
		e.maxShardLen = 0
		shouldFlush = true
	}
	e.mu.Unlock()

	if err := e.sendFunc(pkt); err != nil {
		return err
	}

	if shouldFlush && flushParCnt > 0 {
		for _, p := range encodeParityShards(flushGID, flushShards, flushMaxLen, flushParCnt) {
			if err := e.sendFunc(p); err != nil {
				break
			}
		}
	}
	return nil
}

func (e *fecEncoder) flushGroup(gid uint16) {
	e.mu.Lock()
	if e.closed || e.groupID != gid || len(e.shards) == 0 {
		e.mu.Unlock()
		return
	}
	flushShards := e.shards
	flushMaxLen := e.maxShardLen
	flushParCnt := chooseParityCount(len(flushShards), flushMaxLen-fecLenPrefixSize)
	e.groupID++
	e.shards = nil
	e.maxShardLen = 0
	e.timer = nil
	e.mu.Unlock()

	if flushParCnt <= 0 {
		return
	}
	for _, p := range encodeParityShards(gid, flushShards, flushMaxLen, flushParCnt) {
		if err := e.sendFunc(p); err != nil {
			break
		}
	}
}

func (e *fecEncoder) Close() {
	e.mu.Lock()
	e.closed = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	e.shards = nil
	e.maxShardLen = 0
	e.mu.Unlock()
}

// --- FEC Decoder ---

type fecGroup struct {
	at           time.Time
	dataShards   int // 0 until a parity shard reveals the finalized K
	parityShards int
	shardLen     int
	completed    bool
	delivered    [fecMaxDataShards]bool
	shards       [fecMaxDataShards + fecMaxParityShards][]byte
}

type fecDecoder struct {
	mu     sync.Mutex
	groups map[uint16]*fecGroup
}

func (d *fecDecoder) getOrCreateLocked(groupID uint16, now time.Time) *fecGroup {
	if d.groups == nil {
		d.groups = make(map[uint16]*fecGroup)
	}
	for id, g := range d.groups {
		if now.Sub(g.at) > fecGroupTTL {
			delete(d.groups, id)
		}
	}
	g, ok := d.groups[groupID]
	if ok {
		return g
	}
	if len(d.groups) >= fecMaxGroups {
		var oldestID uint16
		var oldestTime time.Time
		first := true
		for id, eg := range d.groups {
			if first || eg.at.Before(oldestTime) {
				oldestID = id
				oldestTime = eg.at
				first = false
			}
		}
		delete(d.groups, oldestID)
	}
	g = &fecGroup{at: now}
	d.groups[groupID] = g
	return g
}

func (d *fecDecoder) Feed(raw []byte) [][]byte {
	if len(raw) < fecDataHeaderSize {
		return nil
	}
	typ := raw[0]
	groupID := binary.BigEndian.Uint16(raw[1:3])
	shardIdx := int(raw[3])
	now := time.Now()

	d.mu.Lock()
	defer d.mu.Unlock()

	g := d.getOrCreateLocked(groupID, now)
	if g.completed {
		return nil
	}
	g.at = now

	var out [][]byte
	switch typ {
	case fecTypeData:
		if shardIdx >= fecMaxDataShards {
			return nil
		}
		origLen := int(binary.BigEndian.Uint16(raw[4:6]))
		if origLen != len(raw)-fecDataHeaderSize {
			return nil
		}
		if g.delivered[shardIdx] {
			return nil
		}
		payload := make([]byte, origLen)
		copy(payload, raw[fecDataHeaderSize:])
		g.delivered[shardIdx] = true
		out = append(out, payload)

		rsShard := make([]byte, fecLenPrefixSize+origLen)
		copy(rsShard, raw[4:])
		g.shards[shardIdx] = rsShard

	case fecTypeParity:
		if len(raw) < fecParityHeaderSize {
			return nil
		}
		k := int(raw[4])
		m := int(raw[5])
		shardLen := int(binary.BigEndian.Uint16(raw[6:8]))
		if k < 1 || k > fecMaxDataShards || m < 1 || m > fecMaxParityShards {
			return nil
		}
		if shardIdx < k || shardIdx >= k+m {
			return nil
		}
		if shardLen < fecLenPrefixSize || shardLen != len(raw)-fecParityHeaderSize {
			return nil
		}
		if g.dataShards != 0 && (g.dataShards != k || g.parityShards != m || g.shardLen != shardLen) {
			return nil
		}
		g.dataShards = k
		g.parityShards = m
		g.shardLen = shardLen
		if g.shards[shardIdx] == nil {
			pShard := make([]byte, shardLen)
			copy(pShard, raw[fecParityHeaderSize:])
			g.shards[shardIdx] = pShard
		}

	default:
		return nil
	}

	if recovered := d.tryRecoverLocked(g); len(recovered) > 0 {
		out = append(out, recovered...)
	}
	return out
}

func (d *fecDecoder) tryRecoverLocked(g *fecGroup) [][]byte {
	k := g.dataShards
	m := g.parityShards
	if k == 0 || g.completed {
		return nil
	}
	deliveredCount := 0
	for i := 0; i < k; i++ {
		if g.delivered[i] {
			deliveredCount++
		}
	}
	if deliveredCount == k {
		g.completed = true
		for i := range g.shards {
			g.shards[i] = nil
		}
		return nil
	}

	sel := make([]int, 0, k)
	for i := 0; i < k+m && len(sel) < k; i++ {
		if g.shards[i] != nil {
			sel = append(sel, i)
		}
	}
	if len(sel) < k {
		return nil
	}

	sub := make([][]byte, k)
	for row, idx := range sel {
		r := make([]byte, k)
		if idx < k {
			r[idx] = 1
		} else {
			p := idx - k
			for j := 0; j < k; j++ {
				r[j] = cauchyCoeff(p, j, m)
			}
		}
		sub[row] = r
	}
	inv, ok := invertMatrixGF(sub)
	if !ok {
		return nil
	}

	var recovered [][]byte
	for r := 0; r < k; r++ {
		if g.delivered[r] {
			continue
		}
		rebuilt := make([]byte, g.shardLen)
		for c, idx := range sel {
			mulAddSlice(rebuilt, g.shards[idx], inv[r][c])
		}
		origLen := int(binary.BigEndian.Uint16(rebuilt[:fecLenPrefixSize]))
		if origLen > len(rebuilt)-fecLenPrefixSize {
			continue
		}
		payload := make([]byte, origLen)
		copy(payload, rebuilt[fecLenPrefixSize:fecLenPrefixSize+origLen])
		g.delivered[r] = true
		recovered = append(recovered, payload)
	}

	g.completed = true
	for i := range g.shards {
		g.shards[i] = nil
	}
	return recovered
}
