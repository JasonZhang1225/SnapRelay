package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
)

var wsFrameMagic = [4]byte{'S', 'R', 'W', '1'}

const (
	wsHeaderLen      = 8 // 4B magic + 1B type + 1B flags/kind + 2B reqID length
	wsTypeFrame byte = 0x01
	wsTypeAck   byte = 0x02

	wsKindImage byte = 0x01
	wsKindProbe byte = 0x02
)

var errInvalidWSFrame = errors.New("invalid SRW1 WebSocket frame")

func encodeWSFrame(req, kind string, payload []byte) ([]byte, error) {
	if !validReqID(req) {
		return nil, errInvalidWSFrame
	}
	var kindByte byte
	switch kind {
	case "image":
		kindByte = wsKindImage
	case "probe":
		kindByte = wsKindProbe
	default:
		return nil, errInvalidWSFrame
	}
	out := make([]byte, wsHeaderLen+len(req)+len(payload))
	copy(out[0:4], wsFrameMagic[:])
	out[4] = wsTypeFrame
	out[5] = kindByte
	binary.BigEndian.PutUint16(out[6:8], uint16(len(req)))
	copy(out[wsHeaderLen:], req)
	copy(out[wsHeaderLen+len(req):], payload)
	return out, nil
}

func encodeWSAck(req string, payload []byte) ([]byte, error) {
	if !validReqID(req) || len(payload) > defaultMaxAckBytes {
		return nil, errInvalidWSFrame
	}
	out := make([]byte, wsHeaderLen+len(req)+len(payload))
	copy(out[0:4], wsFrameMagic[:])
	out[4] = wsTypeAck
	out[5] = 0
	binary.BigEndian.PutUint16(out[6:8], uint16(len(req)))
	copy(out[wsHeaderLen:], req)
	copy(out[wsHeaderLen+len(req):], payload)
	return out, nil
}

func decodeWSMessage(raw []byte, maxPayload int64) (msgType byte, kind string, req string, payload []byte, err error) {
	if len(raw) < wsHeaderLen {
		return 0, "", "", nil, errInvalidWSFrame
	}
	if raw[0] != wsFrameMagic[0] || raw[1] != wsFrameMagic[1] || raw[2] != wsFrameMagic[2] || raw[3] != wsFrameMagic[3] {
		return 0, "", "", nil, errInvalidWSFrame
	}
	msgType = raw[4]
	flags := raw[5]
	reqLen := int(binary.BigEndian.Uint16(raw[6:8]))
	if reqLen < 8 || reqLen > 64 || len(raw) < wsHeaderLen+reqLen {
		return 0, "", "", nil, errInvalidWSFrame
	}
	req = string(raw[wsHeaderLen : wsHeaderLen+reqLen])
	if !validReqID(req) {
		return 0, "", "", nil, errInvalidWSFrame
	}
	payload = raw[wsHeaderLen+reqLen:]
	if maxPayload >= 0 && int64(len(payload)) > maxPayload {
		return 0, "", "", nil, errTooLarge
	}
	switch msgType {
	case wsTypeFrame:
		switch flags {
		case wsKindImage:
			kind = "image"
		case wsKindProbe:
			kind = "probe"
		default:
			return 0, "", "", nil, errInvalidWSFrame
		}
		if len(payload) < 32 {
			return 0, "", "", nil, errInvalidWSFrame
		}
	case wsTypeAck:
		if flags != 0 {
			return 0, "", "", nil, errInvalidWSFrame
		}
	default:
		return 0, "", "", nil, errInvalidWSFrame
	}
	return msgType, kind, req, payload, nil
}

type wsClient struct {
	id        uint64
	room      string
	ip        string
	conn      *websocket.Conn
	notify    chan struct{}
	cancel    context.CancelFunc
	closeOnce sync.Once
}

func (c *wsClient) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

func (c *wsClient) close(code websocket.StatusCode, reason string) {
	c.closeOnce.Do(func() {
		c.cancel()
		_ = c.conn.Close(code, reason)
	})
}

func (c *wsClient) closeNow() {
	c.closeOnce.Do(func() {
		c.cancel()
		_ = c.conn.CloseNow()
	})
}

func (s *relayServer) reserveWSSlot(ip, room string) (int, string) {
	now := s.cfg.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gcLocked(now)
	if s.activeWSConns >= s.cfg.maxWSConns {
		return http.StatusServiceUnavailable, "Too many WebSocket connections"
	}
	if s.wsPerIP[ip] >= s.cfg.maxWSPerIP {
		return http.StatusTooManyRequests, "Too many WebSocket connections from source"
	}
	if _, exists := s.rooms[room]; !exists && len(s.rooms) >= s.cfg.maxRooms {
		return http.StatusServiceUnavailable, "Room capacity reached"
	}
	s.activeWSConns++
	s.wsPerIP[ip]++
	return 0, ""
}

func (s *relayServer) releaseWSSlot(ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.activeWSConns > 0 {
		s.activeWSConns--
	}
	if cur := s.wsPerIP[ip]; cur <= 1 {
		delete(s.wsPerIP, ip)
	} else {
		s.wsPerIP[ip] = cur - 1
	}
}

func (s *relayServer) popForWSLocked(rm *roomState, client *wsClient, now time.Time) *pendingFrame {
	if rm.ws != client {
		return nil
	}
	if len(rm.inFlight) >= s.cfg.maxRoomInFlight {
		return nil
	}
	for {
		f := s.popLocked(rm, now)
		if f == nil {
			return nil
		}
		select {
		case <-f.cancelCh:
			s.releaseFrameBytesLocked(f)
			continue
		default:
		}
		rm.inFlight[f.req] = f
		return f
	}
}

func (s *relayServer) closeAllWS(ctx context.Context) {
	s.mu.Lock()
	var active []*wsClient
	for _, rm := range s.rooms {
		if rm.ws != nil {
			active = append(active, rm.ws)
		}
	}
	s.mu.Unlock()

	for _, c := range active {
		go c.close(websocket.StatusGoingAway, "server shutting down")
	}
	done := make(chan struct{})
	go func() {
		s.wsWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		for _, c := range active {
			c.closeNow()
		}
	}
}

func (s *relayServer) handleWS(w http.ResponseWriter, r *http.Request) {
	// 1. Source IP rate-limit check (ignores spoofable X-Forwarded-For / X-Real-IP).
	ip, ok := s.acquireClient(r)
	if !ok {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
		return
	}
	releasedHTTP := false
	defer func() {
		if !releasedHTTP {
			s.releaseClient(ip)
		}
	}()

	// 2. Authenticate strictly BEFORE room inspection or WebSocket upgrade.
	if !s.authorize(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	room := r.URL.Query().Get("room")
	if !validHexRoom(room) {
		http.Error(w, "Invalid room", http.StatusBadRequest)
		return
	}

	// 3. Enforce global/per-IP WebSocket and room capacity limits before upgrade.
	if status, msg := s.reserveWSSlot(ip, room); status != 0 {
		w.Header().Set("Retry-After", "1")
		http.Error(w, msg, status)
		return
	}
	wsSlotHeld := true
	defer func() {
		if wsSlotHeld {
			s.releaseWSSlot(ip)
		}
	}()

	// 4. Clear http.Server deadlines before hijacking for long-lived WebSocket connection.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	// Payloads are AES-256-GCM ciphertext (incompressible); disable permessage-deflate.
	// Default Origin verification allows non-browser clients (no Origin) and rejects cross-origin browsers.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	// Handshake succeeded; move concurrency accounting from HTTP in-flight to WS slot.
	s.releaseClient(ip)
	releasedHTTP = true

	conn.SetReadLimit(s.cfg.maxWSReadBytes)
	connCtx, cancel := context.WithCancel(context.Background())

	s.mu.Lock()
	now := s.cfg.now()
	rm, err := s.getRoomLocked(room, now, true)
	if err != nil {
		s.mu.Unlock()
		cancel()
		_ = conn.Close(websocket.StatusTryAgainLater, "room capacity reached")
		return
	}
	s.nextWSID++
	client := &wsClient{
		id:     s.nextWSID,
		room:   room,
		ip:     ip,
		conn:   conn,
		notify: make(chan struct{}, 1),
		cancel: cancel,
	}
	oldWS := rm.ws
	oldWaiter := rm.waiter
	rm.ws = client
	rm.waiter = nil
	rm.lastActivity = now
	hasPending := len(rm.probes) > 0 || rm.imageSlot != nil
	s.wsWG.Add(1)
	s.mu.Unlock()

	if oldWaiter != nil {
		select {
		case oldWaiter.ch <- nil:
		default:
		}
		close(oldWaiter.ch)
	}
	if oldWS != nil {
		go oldWS.close(websocket.StatusGoingAway, "replaced by newer connection")
	}
	if hasPending {
		client.signal()
	}

	var loops sync.WaitGroup
	// Writer goroutine: pops probe-first / latest-wins frames from roomState and writes SRW1 binary frames.
	loops.Add(1)
	go func() {
		defer loops.Done()
		for {
			for {
				s.mu.Lock()
				f := s.popForWSLocked(rm, client, s.cfg.now())
				s.mu.Unlock()
				if f == nil {
					break
				}
				wire, encErr := encodeWSFrame(f.req, f.kind, f.data)
				if encErr != nil {
					s.failInFlightFrame(rm, f, http.StatusInternalServerError, "Frame encode error")
					continue
				}
				wctx, wcancel := context.WithTimeout(connCtx, s.cfg.wsWriteTimeout)
				werr := conn.Write(wctx, websocket.MessageBinary, wire)
				wcancel()
				if werr != nil {
					s.failInFlightFrame(rm, f, http.StatusServiceUnavailable, "Receiver disconnected")
					client.closeNow()
					return
				}
			}
			select {
			case <-client.notify:
			case <-connCtx.Done():
				return
			}
		}
	}()

	// Heartbeat goroutine: sends RFC 6455 Ping frames and drops stalled connections if Pong times out.
	loops.Add(1)
	go func() {
		defer loops.Done()
		ticker := time.NewTicker(s.cfg.wsPingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-connCtx.Done():
				return
			case <-ticker.C:
				pctx, pcancel := context.WithTimeout(connCtx, s.cfg.wsPongTimeout)
				perr := conn.Ping(pctx)
				pcancel()
				if perr != nil {
					client.closeNow()
					return
				}
				s.mu.Lock()
				rm.lastActivity = s.cfg.now()
				s.mu.Unlock()
			}
		}
	}()

	// Reader loop (also pumps Ping/Pong/Close control frames inside coder/websocket).
	for {
		msgType, data, rerr := conn.Read(connCtx)
		if rerr != nil {
			break
		}
		if msgType != websocket.MessageBinary {
			client.close(websocket.StatusUnsupportedData, "binary SRW1 frames required")
			break
		}
		frameType, _, reqID, ackData, derr := decodeWSMessage(data, defaultMaxAckBytes)
		if derr != nil || frameType != wsTypeAck {
			status := websocket.StatusProtocolError
			if errors.Is(derr, errTooLarge) {
				status = websocket.StatusMessageTooBig
			}
			client.close(status, "invalid SRW1 ack")
			break
		}
		// Strictly scoped to this connection's authenticated room.
		_, _ = s.deliverAck(room, reqID, ackData)
	}

	cancel()
	loops.Wait()

	s.mu.Lock()
	if rm.ws == client {
		rm.ws = nil
		rm.lastActivity = s.cfg.now()
	}
	s.mu.Unlock()

	client.closeNow()
	s.releaseWSSlot(ip)
	wsSlotHeld = false
	s.wsWG.Done()
}

func (s *relayServer) failInFlightFrame(rm *roomState, f *pendingFrame, status int, msg string) {
	s.mu.Lock()
	if cur, ok := rm.inFlight[f.req]; ok && cur == f {
		delete(rm.inFlight, f.req)
		s.releaseFrameBytesLocked(f)
		rm.lastActivity = s.cfg.now()
	}
	s.mu.Unlock()
	select {
	case f.ackCh <- ackResult{errStatus: status, errMsg: msg}:
	default:
	}
}
