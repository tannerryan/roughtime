// Copyright (c) 2026 Tanner Ryan. All rights reserved. Use of this source code
// is governed by a BSD-style license that can be found in the LICENSE file.

//go:build linux

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tannerryan/roughtime/protocol"
	"go.uber.org/zap"
	"golang.org/x/net/ipv6"
	"golang.org/x/sys/unix"
)

// idleReadTimeout bounds ReadBatch blocking so ctx cancellation is observed
// promptly.
const idleReadTimeout = 500 * time.Millisecond

// socketRecvBuffer is the requested receive-buffer size for each UDP socket.
const socketRecvBuffer = 8 * 1024 * 1024

// udpHasQueue is false: the SO_REUSEPORT fast path processes batches inline, so
// dropQueue can't fire and the series is not registered.
const udpHasQueue = false

// readErrorBackoff throttles the worker loop after a non-deadline ReadBatch
// error.
const readErrorBackoff = 100 * time.Millisecond

// reqBufPool recycles per-packet copy buffers so payloads survive the next
// recvmmsg.
var reqBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, maxPacketSize)
		return &b
	},
}

// listen starts one SO_REUSEPORT worker per GOMAXPROCS (cgroup-aware, unlike
// NumCPU, so it won't oversubscribe in CPU-limited containers), each on its own
// recvmmsg/sendmmsg loop.
func listen(ctx context.Context, state *atomic.Pointer[certState], listenPort int) error {
	listenLog := logger.Named("listener")
	numWorkers := max(1, runtime.GOMAXPROCS(0))
	addr := serverListenAddr(listenPort)
	maxSize := batchMaxSize
	maxLatency := batchMaxLatency

	conns := make([]net.PacketConn, 0, numWorkers)
	for i := range numWorkers {
		c, err := listenReusePort(ctx, "udp", addr)
		if err != nil {
			for _, prev := range conns {
				_ = prev.Close()
			}
			return fmt.Errorf("binding worker %d: %w", i, err)
		}
		if udp, ok := c.(*net.UDPConn); ok {
			applyReadBuffer(listenLog.With(zap.Int("worker", i)), udp)
		}
		conns = append(conns, c)
	}

	listenLog.Info("listening",
		zap.String("addr", addr),
		zap.Int("workers", numWorkers),
	)
	go func() {
		<-ctx.Done()
		for _, c := range conns {
			_ = c.SetDeadline(time.Unix(1, 0))
		}
	}()

	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Go(func() {
			wlog := listenLog.With(zap.Int("worker", i))
			// restart on panic so the SO_REUSEPORT pool doesn't shrink
			superviseLoop(ctx, wlog, "udp worker", func() {
				worker(ctx, wlog, state, c, maxSize, maxLatency, isFlexPort(listenPort))
			})
		})
	}
	wg.Wait()

	for _, c := range conns {
		_ = c.Close()
	}
	listenLog.Info("shutdown complete",
		zap.Uint64("received_total", requestsReceived.total()),
		zap.Uint64("responded_total", requestsResponded.total()),
		zap.Uint64("dropped_total", requestsDropped.total()),
		zap.Uint64("amp_suppressed_total", statsAmpDropped.Load()),
		zap.Uint64("panics_total", statsPanics.Load()),
		zap.Uint64("batches_total", statsBatches.Load()),
		zap.Uint64("batched_reqs_total", statsBatchedReqs.Load()),
		zap.Uint64("batch_errs_total", statsBatchErrs.Load()),
		zap.Uint64("worker_exits_total", statsWorkerExits.Load()),
	)
	return nil
}

// worker reads, validates, signs, and responds in batches until ctx is done.
func worker(ctx context.Context, log *zap.Logger, state *atomic.Pointer[certState], conn net.PacketConn, maxSize int, maxLatency time.Duration, allowDrafts bool) {
	defer func() {
		if ctx.Err() == nil {
			statsWorkerExits.Add(1)
		}
	}()

	p := ipv6.NewPacketConn(conn)
	// The extra byte makes oversize detection independent of MSG_TRUNC while
	// still retaining the flag check for datagrams larger than this buffer.
	msgs := makeMessages(maxSize, maxPacketSize+1)
	batchBuf := make([]validatedRequest, 0, maxSize)

	for ctx.Err() == nil {
		batch, hardErr := collectBatch(log, conn, p, msgs, batchBuf[:0], maxLatency, state, allowDrafts)
		if len(batch) > 0 {
			respond(ctx, log, conn, p, state, batch)
			clear(batch)
		}
		// throttle the loop on persistent non-deadline read errors so a wedged
		// socket can't burn a core, ctx.Done preempts the sleep
		if hardErr {
			select {
			case <-ctx.Done():
				return
			case <-time.After(readErrorBackoff):
			}
		}
	}
}

// collectBatch fills batch up to its capacity. A true second result means the
// first read failed for a reason other than its deadline.
func collectBatch(log *zap.Logger, conn net.PacketConn, p *ipv6.PacketConn, msgs []ipv6.Message, batch []validatedRequest, maxLatency time.Duration, state *atomic.Pointer[certState], allowDrafts bool) ([]validatedRequest, bool) {
	maxSize := cap(batch)
	_ = conn.SetReadDeadline(time.Now().Add(idleReadTimeout))
	n, err := p.ReadBatch(msgs, 0)
	if err != nil {
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			log.Warn("ReadBatch failed", zap.Error(err))
			return nil, true
		}
		return nil, false
	}

	harvest(log, msgs[:n], state.Load(), &batch, allowDrafts)
	if len(batch) >= maxSize {
		return batch, false
	}

	deadline := time.Now().Add(maxLatency)
	for len(batch) < maxSize {
		_ = conn.SetReadDeadline(deadline)
		rem := min(maxSize-len(batch), len(msgs))
		n, err := p.ReadBatch(msgs[:rem], 0)
		if err != nil {
			break
		}
		harvest(log, msgs[:n], state.Load(), &batch, allowDrafts)
	}
	return batch, false
}

// harvest validates each datagram into pooled buffers, which respond returns to
// the pool.
func harvest(log *zap.Logger, msgs []ipv6.Message, st *certState, batch *[]validatedRequest, allowDrafts bool) {
	for i := range msgs {
		n := msgs[i].N
		if msgs[i].Flags&unix.MSG_TRUNC != 0 || n > maxPacketSize {
			incDropped(transportUDP, dropOversize)
			if ce := log.Check(zap.DebugLevel, "dropped truncated UDP request"); ce != nil {
				ce.Write(zap.Any("peer", msgs[i].Addr), zap.Int("reported_size", n), zap.Int("buffer_size", len(msgs[i].Buffers[0])))
			}
			continue
		}
		if n < minRequestSize {
			incDropped(transportUDP, dropUndersize)
			if ce := log.Check(zap.DebugLevel, "dropped undersize request"); ce != nil {
				ce.Write(zap.Any("peer", msgs[i].Addr), zap.Int("size", n))
			}
			continue
		}
		peer, ok := msgs[i].Addr.(*net.UDPAddr)
		if !ok {
			// non-UDP address family from recvmmsg counts as malformed input
			incDropped(transportUDP, dropParse)
			continue
		}
		bufPtr := reqBufPool.Get().(*[]byte)
		copy(*bufPtr, msgs[i].Buffers[0][:n])

		vr, reason, ok := validateRequest(log, (*bufPtr)[:n], peer, n, bufPtr, st, allowDrafts)
		if !ok {
			reqBufPool.Put(bufPtr)
			incDropped(transportUDP, reason)
			continue
		}
		udpReceivedEd.Add(1)
		*batch = append(*batch, vr)
	}
}

// respond groups items by (version, hasType), signs, and writes via sendmmsg.
func respond(ctx context.Context, log *zap.Logger, conn net.PacketConn, p *ipv6.PacketConn, state *atomic.Pointer[certState], items []validatedRequest) {
	defer func() {
		for i := range items {
			if items[i].bufPtr != nil {
				reqBufPool.Put(items[i].bufPtr)
				items[i].bufPtr = nil
			}
		}
	}()

	// group holds requests sharing one signing operation.
	type group struct {
		ver   protocol.Version
		items []validatedRequest
	}
	var groups []*group
	idx := make(map[batchKey]int, 2)

	for _, v := range items {
		// NoncInSREP versions cannot aggregate
		if protocol.NoncInSREP(v.version, v.req.HasType) {
			groups = append(groups, &group{ver: v.version, items: []validatedRequest{v}})
			continue
		}
		key := batchKey{version: v.version, hasType: v.req.HasType, rfcOnly: v.rfcOnly}
		if i, ok := idx[key]; ok {
			groups[i].items = append(groups[i].items, v)
			continue
		}
		idx[key] = len(groups)
		groups = append(groups, &group{ver: v.version, items: []validatedRequest{v}})
	}

	out := make([]ipv6.Message, 0, len(items))
	for _, g := range groups {
		for _, r := range signAndBuildRepliesCurrent(log, state, g.ver, g.items) {
			out = append(out, ipv6.Message{
				Addr:    r.peer,
				Buffers: [][]byte{r.bytes},
			})
		}
	}

	remaining, lastN, err := drainUDPBatch(ctx, len(out), func(offset int) (int, error) {
		_ = conn.SetWriteDeadline(time.Now().Add(udpWriteTimeout))
		return p.WriteBatch(out[offset:], 0)
	}, func(n int) {
		udpRespondedEd.Add(uint64(n))
	}, func(err error) {
		log.Warn("WriteBatch dropped datagram", zap.Error(err))
		incDropped(transportUDP, dropWrite)
	})
	if err != nil {
		log.Warn("WriteBatch failed", zap.Error(err), zap.Int("written", lastN), zap.Int("dropped", remaining))
	}
	for range remaining {
		incDropped(transportUDP, dropWrite)
	}
}

// listenReusePort binds with SO_REUSEPORT and disables IPV6_V6ONLY for udp6.
func listenReusePort(ctx context.Context, network, address string) (net.PacketConn, error) {
	lc := net.ListenConfig{
		Control: func(ctrlNetwork, _ string, c syscall.RawConn) error {
			var opErr error
			err := c.Control(func(fd uintptr) {
				if opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); opErr != nil {
					return
				}
				if ctrlNetwork == "udp6" {
					opErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
				}
			})
			if err != nil {
				return err
			}
			return opErr
		},
	}
	return lc.ListenPacket(ctx, network, address)
}

// makeMessages pre-allocates a batch of ipv6.Messages with per-slot read
// buffers.
func makeMessages(count, size int) []ipv6.Message {
	msgs := make([]ipv6.Message, count)
	for i := range msgs {
		msgs[i] = ipv6.Message{Buffers: [][]byte{make([]byte, size)}}
	}
	return msgs
}
