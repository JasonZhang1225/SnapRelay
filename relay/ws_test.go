package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

const testRoomB = "fedcba9876543210fedcba9876543210"

func wsURLFromHTTP(httpURL, pathAndQuery string) string {
	if strings.HasPrefix(httpURL, "https://") {
		return "wss://" + strings.TrimPrefix(httpURL, "https://") + pathAndQuery
	}
	return "ws://" + strings.TrimPrefix(httpURL, "http://") + pathAndQuery
}

func dialWS(t *testing.T, ctx context.Context, rawURL string, hdr http.Header, httpClient *http.Client) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	opts := &websocket.DialOptions{
		HTTPHeader: hdr,
		HTTPClient: httpClient,
	}
	return websocket.Dial(ctx, rawURL, opts)
}

func TestStatusReportsWebSocketCapability(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/v1/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var body struct {
		OK bool `json:"ok"`
		V  int  `json:"v"`
		WS bool `json:"ws"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if !body.OK || body.V != 1 || !body.WS {
		t.Fatalf("unexpected status JSON: %+v", body)
	}
}

func TestWSAuthAndValidationOrdering(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Missing auth -> 401 and MUST NOT create room or leak WS slot.
	_, resp, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), nil, nil)
	if err == nil {
		t.Fatal("expected dial error without auth")
	}
	if resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got resp=%v err=%v", resp, err)
	}

	// 2. Wrong auth -> 401.
	hdr := http.Header{"X-Relay-Auth": []string{"wrong-secret-0123456789"}}
	_, resp, err = dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong auth, got resp=%v err=%v", resp, err)
	}

	// 3. Invalid room with valid auth -> 400.
	validHdr := http.Header{"Authorization": []string{"Bearer " + testSecret}}
	_, resp, err = dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room=not-hex"), validHdr, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid room, got resp=%v err=%v", resp, err)
	}

	// 4. Cross-origin browser request -> rejected (403) against CSWSH.
	crossOrigin := http.Header{
		"X-Relay-Auth": []string{testSecret},
		"Origin":       []string{"https://evil.example.invalid"},
	}
	_, resp, err = dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), crossOrigin, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin browser request, got resp=%v err=%v", resp, err)
	}

	// 5. Non-upgrade HTTP GET with valid auth fails upgrade and must NOT create room or leak slot.
	req, _ := http.NewRequest("GET", ts.URL+"/v1/ws?room="+testRoom, nil)
	req.Header.Set("X-Relay-Auth", testSecret)
	httpResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	httpResp.Body.Close()
	if httpResp.StatusCode == http.StatusOK || httpResp.StatusCode == http.StatusSwitchingProtocols {
		t.Fatalf("expected non-upgrade failure status, got %d", httpResp.StatusCode)
	}

	srv.mu.Lock()
	rooms := len(srv.rooms)
	activeWS := srv.activeWSConns
	srv.mu.Unlock()
	if rooms != 0 || activeWS != 0 {
		t.Fatalf("expected 0 rooms and 0 active WS after rejected handshakes, got rooms=%d ws=%d", rooms, activeWS)
	}
}

func TestWSPushFrameAndAckRoundTripAndRoomIsolation(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}
	connA, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatalf("dial room A failed: %v", err)
	}
	defer connA.CloseNow()

	connB, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoomB), hdr, nil)
	if err != nil {
		t.Fatalf("dial room B failed: %v", err)
	}
	defer connB.CloseNow()

	payload := bytes.Repeat([]byte{0xA5}, 1024)
	reqID := "11111111-2222-3333-4444-555555555555"

	pushDone := make(chan struct {
		code int
		body []byte
		err  error
	}, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req="+reqID+"&wait=5", bytes.NewReader(payload))
		req.Header.Set("X-Relay-Auth", testSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			pushDone <- struct {
				code int
				body []byte
				err  error
			}{0, nil, err}
			return
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		pushDone <- struct {
			code int
			body []byte
			err  error
		}{resp.StatusCode, b, nil}
	}()

	// Room A receives the SRW1 frame.
	msgType, raw, err := connA.Read(ctx)
	if err != nil {
		t.Fatalf("connA read failed: %v", err)
	}
	if msgType != websocket.MessageBinary {
		t.Fatalf("expected binary message, got %v", msgType)
	}
	ft, kind, gotReq, gotPayload, err := decodeWSMessage(raw, defaultMaxBytes)
	if err != nil {
		t.Fatalf("decodeWSMessage failed: %v", err)
	}
	if ft != wsTypeFrame || kind != "image" || gotReq != reqID || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("unexpected frame: type=%d kind=%s req=%s len=%d", ft, kind, gotReq, len(gotPayload))
	}

	// Room B MUST NOT be able to spoof ACK for Room A's request!
	spoofAck, err := encodeWSAck(reqID, []byte("spoofed-from-room-B"))
	if err != nil {
		t.Fatal(err)
	}
	if err := connB.Write(ctx, websocket.MessageBinary, spoofAck); err != nil {
		t.Fatalf("connB write failed: %v", err)
	}
	select {
	case res := <-pushDone:
		t.Fatalf("room B spoofed ACK succeeded! got code=%d body=%q", res.code, string(res.body))
	case <-time.After(120 * time.Millisecond):
		// Good: room B ACK was ignored.
	}

	// Room A sends legitimate encrypted ACK on the same WS connection.
	realAck, err := encodeWSAck(reqID, []byte("encrypted-ack-from-A"))
	if err != nil {
		t.Fatal(err)
	}
	if err := connA.Write(ctx, websocket.MessageBinary, realAck); err != nil {
		t.Fatalf("connA write ack failed: %v", err)
	}

	res := <-pushDone
	if res.err != nil || res.code != http.StatusOK || string(res.body) != "encrypted-ack-from-A" {
		t.Fatalf("unexpected push result: err=%v code=%d body=%q", res.err, res.code, string(res.body))
	}

	// Verify budget returned to zero.
	srv.mu.Lock()
	used := srv.usedBytes
	srv.mu.Unlock()
	if used != 0 {
		t.Fatalf("expected usedBytes=0, got %d", used)
	}
}

func TestWSLatestWinsAndProbePriority(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}
	conn, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	// Push first image (will be delivered to WS, stay inFlight without ACK yet).
	img1Ch := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=aaaa1111-1111-1111-1111-111111111111&wait=5", bytes.NewReader(bytes.Repeat([]byte{1}, 64)))
		req.Header.Set("X-Relay-Auth", testSecret)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			img1Ch <- -1
			return
		}
		r.Body.Close()
		img1Ch <- r.StatusCode
	}()

	// Read first image on WS, do NOT ACK it yet.
	_, raw1, err := conn.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, kind1, req1, _, err := decodeWSMessage(raw1, defaultMaxBytes)
	if err != nil || kind1 != "image" || req1 != "aaaa1111-1111-1111-1111-111111111111" {
		t.Fatalf("unexpected first frame: kind=%s req=%s err=%v", kind1, req1, err)
	}

	// Push second image -> latest-wins MUST immediately supersede first in-flight image with 409!
	img2Ch := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=bbbb2222-2222-2222-2222-222222222222&wait=5", bytes.NewReader(bytes.Repeat([]byte{2}, 64)))
		req.Header.Set("X-Relay-Auth", testSecret)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			img2Ch <- -1
			return
		}
		r.Body.Close()
		img2Ch <- r.StatusCode
	}()

	if code := <-img1Ch; code != http.StatusConflict {
		t.Fatalf("expected img1 superseded with 409, got %d", code)
	}

	// Also push a probe concurrently; both img2 and probe should succeed without probe cancelling img2!
	probeCh := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=cccc3333-3333-3333-3333-333333333333&wait=5", bytes.NewReader(bytes.Repeat([]byte{3}, 48)))
		req.Header.Set("X-Relay-Auth", testSecret)
		req.Header.Set("X-Relay-Kind", "probe")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			probeCh <- -1
			return
		}
		r.Body.Close()
		probeCh <- r.StatusCode
	}()

	// Read and ACK the next two frames (img2 and probe).
	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		_, raw, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, kind, rid, _, err := decodeWSMessage(raw, defaultMaxBytes)
		if err != nil {
			t.Fatal(err)
		}
		seen[kind+":"+rid] = true
		ack, _ := encodeWSAck(rid, []byte("ok-"+kind))
		if err := conn.Write(ctx, websocket.MessageBinary, ack); err != nil {
			t.Fatal(err)
		}
	}
	if !seen["image:bbbb2222-2222-2222-2222-222222222222"] || !seen["probe:cccc3333-3333-3333-3333-333333333333"] {
		t.Fatalf("expected both img2 and probe, saw %v", seen)
	}
	if c2, cp := <-img2Ch, <-probeCh; c2 != http.StatusOK || cp != http.StatusOK {
		t.Fatalf("expected 200 for img2 and probe, got img2=%d probe=%d", c2, cp)
	}

	// Stale ACK for superseded img1 must NOT break the WS connection.
	staleAck, _ := encodeWSAck(req1, []byte("late-ack"))
	if err := conn.Write(ctx, websocket.MessageBinary, staleAck); err != nil {
		t.Fatal(err)
	}
	// Verify a follow-up probe still round-trips cleanly on the same WS connection.
	followDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=ffff9999-9999-9999-9999-999999999999&wait=5", bytes.NewReader(bytes.Repeat([]byte{5}, 48)))
		req.Header.Set("X-Relay-Auth", testSecret)
		req.Header.Set("X-Relay-Kind", "probe")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			followDone <- -1
			return
		}
		r.Body.Close()
		followDone <- r.StatusCode
	}()
	_, followRaw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("WS should remain healthy after stale ACK: %v", err)
	}
	_, fkind, freq, _, err := decodeWSMessage(followRaw, defaultMaxBytes)
	if err != nil || fkind != "probe" || freq != "ffff9999-9999-9999-9999-999999999999" {
		t.Fatalf("unexpected follow-up probe: kind=%s req=%s err=%v", fkind, freq, err)
	}
	fack, _ := encodeWSAck(freq, []byte("ok-follow"))
	if err := conn.Write(ctx, websocket.MessageBinary, fack); err != nil {
		t.Fatal(err)
	}
	if code := <-followDone; code != http.StatusOK {
		t.Fatalf("expected follow-up probe 200, got %d", code)
	}
}

func TestWSConcurrentRoomsAndPushCancellation(t *testing.T) {
	srv := newRelayServer(relayConfig{
		auth:       testSecret,
		maxWSPerIP: 16,
		ratePerSec: 500,
		rateBurst:  500,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}

	rooms := []string{
		"10000000000000000000000000000001",
		"20000000000000000000000000000002",
		"30000000000000000000000000000003",
		"40000000000000000000000000000004",
	}

	var wg sync.WaitGroup
	for idx, rm := range rooms {
		conn, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+rm), hdr, nil)
		if err != nil {
			t.Fatalf("dial room %d: %v", idx, err)
		}
		// Receiver loop.
		recvCtx, recvCancel := context.WithCancel(ctx)
		wg.Add(1)
		go func(c *websocket.Conn, roomID string) {
			defer wg.Done()
			defer c.CloseNow()
			for {
				_, raw, rerr := c.Read(recvCtx)
				if rerr != nil {
					return
				}
				_, _, rid, _, derr := decodeWSMessage(raw, defaultMaxBytes)
				if derr != nil {
					t.Errorf("decode error in %s: %v", roomID, derr)
					return
				}
				ack, _ := encodeWSAck(rid, []byte("ack:"+roomID[:4]+":"+rid[:8]))
				if werr := c.Write(recvCtx, websocket.MessageBinary, ack); werr != nil {
					return
				}
			}
		}(conn, rm)

		// Sender burst: 10 sequential images + 5 probes per room in parallel across rooms.
		wg.Add(1)
		go func(roomID string, rIdx int, stopRecv context.CancelFunc) {
			defer wg.Done()
			defer stopRecv()
			for i := 0; i < 10; i++ {
				rid := "a" + string(rune('0'+rIdx)) + "00000" + string(rune('0'+i)) + "-1111-4111-8111-111111111111"
				req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+roomID+"&req="+rid+"&wait=5", bytes.NewReader(bytes.Repeat([]byte{byte(i + rIdx)}, 4096)))
				req.Header.Set("X-Relay-Auth", testSecret)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Errorf("room %s push %d err: %v", roomID, i, err)
					return
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				want := "ack:" + roomID[:4] + ":" + rid[:8]
				if resp.StatusCode != http.StatusOK || string(body) != want {
					t.Errorf("room %s push %d got %d %q want %q", roomID, i, resp.StatusCode, string(body), want)
					return
				}
			}
			// Simulate cancelled racing leg (client aborts HTTP POST).
			cctx, ccancel := context.WithCancel(ctx)
			ccancel()
			req, _ := http.NewRequestWithContext(cctx, "POST", ts.URL+"/v1/push?room="+roomID+"&req=c0000000-0000-4000-8000-000000000000&wait=5", bytes.NewReader(bytes.Repeat([]byte{0xee}, 256)))
			req.Header.Set("X-Relay-Auth", testSecret)
			if resp, err := http.DefaultClient.Do(req); err == nil {
				resp.Body.Close()
			}
		}(rm, idx, recvCancel)
	}

	wg.Wait()
	srv.closeAllWS(ctx)

	srv.mu.Lock()
	used := srv.usedBytes
	activeWS := srv.activeWSConns
	activeImg := srv.activeImageUploads
	srv.mu.Unlock()
	if used != 0 || activeWS != 0 || activeImg != 0 {
		t.Fatalf("expected all resources released, got used=%d activeWS=%d activeImg=%d", used, activeWS, activeImg)
	}
}

func TestWSSupersedesPreviousConnectionAndSupportsHTTPFallbackAck(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}
	conn1, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn1.CloseNow()

	// Second WS on same room takes over and closes conn1 cleanly.
	conn2, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.CloseNow()

	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	_, _, err = conn1.Read(readCtx)
	readCancel()
	if err == nil {
		t.Fatal("expected old conn1 to be closed upon takeover")
	}

	// Deliver frame on conn2, then simulate conn2 dropping mid-decode and Mac sending HTTP fallback /v1/ack.
	reqID := "dddd4444-4444-4444-4444-444444444444"
	pushDone := make(chan string, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req="+reqID+"&wait=5", bytes.NewReader(bytes.Repeat([]byte{9}, 64)))
		req.Header.Set("X-Relay-Auth", testSecret)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			pushDone <- "ERR:" + err.Error()
			return
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		pushDone <- string(b)
	}()

	_, raw, err := conn2.Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, _, gotReq, _, err := decodeWSMessage(raw, defaultMaxBytes)
	if err != nil || gotReq != reqID {
		t.Fatalf("unexpected frame req=%s err=%v", gotReq, err)
	}
	// Close conn2 before ACK, then deliver ACK via POST /v1/ack.
	_ = conn2.Close(websocket.StatusGoingAway, "sim-drop")
	ackReq, _ := http.NewRequest("POST", ts.URL+"/v1/ack?room="+testRoom+"&req="+reqID, strings.NewReader("http-fallback-ack"))
	ackReq.Header.Set("X-Relay-Auth", testSecret)
	ackResp, err := http.DefaultClient.Do(ackReq)
	if err != nil {
		t.Fatal(err)
	}
	ackResp.Body.Close()
	if ackResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for fallback ack, got %d", ackResp.StatusCode)
	}
	if got := <-pushDone; got != "http-fallback-ack" {
		t.Fatalf("expected http-fallback-ack, got %q", got)
	}

	// After conn2 closed (and no HTTP pull), new push MUST immediately fail with 503 Receiver offline.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		active := srv.activeWSConns
		srv.mu.Unlock()
		if active == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	offReq, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=eeee5555-5555-5555-5555-555555555555&wait=2", bytes.NewReader(bytes.Repeat([]byte{1}, 64)))
	offReq.Header.Set("X-Relay-Auth", testSecret)
	offResp, err := http.DefaultClient.Do(offReq)
	if err != nil {
		t.Fatal(err)
	}
	offResp.Body.Close()
	if offResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 after WS disconnect, got %d", offResp.StatusCode)
	}
}

func TestWSHeartbeatEvictsUnresponsiveClientAndSurvivesHTTPWriteTimeout(t *testing.T) {
	srv := newRelayServer(relayConfig{
		auth:           testSecret,
		wsPingInterval: 60 * time.Millisecond,
		wsPongTimeout:  80 * time.Millisecond,
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Intentionally tiny http.Server.WriteTimeout to prove hijacked WS connections are NOT killed by it.
	httpSrv := &http.Server{
		Handler:      srv.handler(),
		WriteTimeout: 100 * time.Millisecond,
	}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	baseURL := "http://" + ln.Addr().String()
	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Healthy client that reads (so coder/websocket replies to pings) stays alive well past WriteTimeout (100ms).
	healthy, _, err := dialWS(t, ctx, wsURLFromHTTP(baseURL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	readDone := make(chan error, 1)
	go func() {
		for {
			_, _, rerr := healthy.Read(ctx)
			if rerr != nil {
				readDone <- rerr
				return
			}
		}
	}()
	time.Sleep(350 * time.Millisecond)
	if err := healthy.Ping(ctx); err != nil {
		t.Fatalf("healthy WS died prematurely (WriteTimeout leak?): %v", err)
	}
	_ = healthy.Close(websocket.StatusNormalClosure, "done")
	<-readDone

	// 2. Unresponsive client (never calls Read, so never sends Pong) gets evicted by server heartbeat.
	dead, _, err := dialWS(t, ctx, wsURLFromHTTP(baseURL, "/v1/ws?room="+testRoomB), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dead.CloseNow()

	evicted := false
	for i := 0; i < 40; i++ {
		srv.mu.Lock()
		rm := srv.rooms[testRoomB]
		gone := rm == nil || rm.ws == nil
		srv.mu.Unlock()
		if gone {
			evicted = true
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !evicted {
		t.Fatal("expected unresponsive WS client to be evicted by heartbeat timeout")
	}
}

func TestWSResourceLimitsAndProtocolErrors(t *testing.T) {
	srv := newRelayServer(relayConfig{
		auth:           testSecret,
		maxWSConns:     3,
		maxWSPerIP:     2,
		maxWSReadBytes: 512,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}

	c1, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c1.CloseNow()

	c2, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoomB), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c2.CloseNow()

	// 3rd WS from same IP hits maxWSPerIP=2 -> 429.
	roomC := "00112233445566778899aabbccddeeff"
	_, resp, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+roomC), hdr, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on maxWSPerIP, got resp=%v err=%v", resp, err)
	}

	// Text frame rejected with StatusUnsupportedData.
	if err := c1.Write(ctx, websocket.MessageText, []byte("hello")); err == nil {
		_, _, rerr := c1.Read(ctx)
		if websocket.CloseStatus(rerr) != websocket.StatusUnsupportedData {
			t.Fatalf("expected StatusUnsupportedData for text frame, got %v (err=%v)", websocket.CloseStatus(rerr), rerr)
		}
	}

	// Malformed binary frame rejected with StatusProtocolError.
	if err := c2.Write(ctx, websocket.MessageBinary, []byte("BAD_MAGIC_PAYLOAD")); err == nil {
		_, _, rerr := c2.Read(ctx)
		if websocket.CloseStatus(rerr) != websocket.StatusProtocolError {
			t.Fatalf("expected StatusProtocolError for malformed frame, got %v (err=%v)", websocket.CloseStatus(rerr), rerr)
		}
	}

	// Oversized binary frame rejected (> maxWSReadBytes=512).
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		n := srv.activeWSConns
		srv.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	c3, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.CloseNow()
	_ = c3.Write(ctx, websocket.MessageBinary, bytes.Repeat([]byte{0x41}, 1024))
	_, _, rerr := c3.Read(ctx)
	if rerr == nil {
		t.Fatal("expected oversized WS message to be rejected")
	}
	if status := websocket.CloseStatus(rerr); status != websocket.StatusMessageTooBig && !errors.Is(rerr, io.EOF) {
		// coder/websocket closes with StatusMessageTooBig on read limit exceeded.
		t.Logf("oversized close status=%v err=%v", status, rerr)
	}
}

func TestWSSOverSelfSignedTLSAndLegacyPullCoexistence(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret})
	cert, _, err := makeSelfSigned([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(srv.handler())
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	ts.StartTLS()
	defer ts.Close()

	tlsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Room A uses 0.7.0 WSS, Room B uses 0.6.0 HTTPS long-polling simultaneously.
	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}
	wsConn, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, tlsClient)
	if err != nil {
		t.Fatalf("WSS dial failed: %v", err)
	}
	defer wsConn.CloseNow()

	var wg sync.WaitGroup
	// WS echo-ack worker for Room A.
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 5; i++ {
			_, raw, rerr := wsConn.Read(ctx)
			if rerr != nil {
				t.Errorf("ws read %d: %v", i, rerr)
				return
			}
			_, _, rid, _, derr := decodeWSMessage(raw, defaultMaxBytes)
			if derr != nil {
				t.Errorf("ws decode: %v", derr)
				return
			}
			ack, _ := encodeWSAck(rid, []byte("ws-ack-"+rid[:8]))
			if werr := wsConn.Write(ctx, websocket.MessageBinary, ack); werr != nil {
				t.Errorf("ws write ack: %v", werr)
				return
			}
		}
	}()

	// Legacy 0.6.0 HTTPS long-poll worker for Room B.
	wg.Add(1)
	go func() {
		defer wg.Done()
		pullReq, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoomB+"&wait=5", nil)
		pullReq.Header.Set("X-Relay-Auth", testSecret)
		pr, perr := tlsClient.Do(pullReq)
		if perr != nil {
			t.Errorf("legacy pull: %v", perr)
			return
		}
		_, _ = io.ReadAll(pr.Body)
		pr.Body.Close()
		rid := pr.Header.Get("X-Relay-Req")
		ackReq, _ := http.NewRequest("POST", ts.URL+"/v1/ack?room="+testRoomB+"&req="+rid, strings.NewReader("legacy-ack"))
		ackReq.Header.Set("X-Relay-Auth", testSecret)
		ar, aerr := tlsClient.Do(ackReq)
		if aerr != nil {
			t.Errorf("legacy ack: %v", aerr)
			return
		}
		ar.Body.Close()
	}()

	time.Sleep(50 * time.Millisecond)

	// Push 5 sequential frames to Room A (WSS) and 1 frame to Room B (legacy HTTPS pull).
	for i := 0; i < 5; i++ {
		rid := "1234567" + string(rune('a'+i)) + "-0000-4000-8000-000000000000"
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req="+rid+"&wait=5", bytes.NewReader(bytes.Repeat([]byte{byte(i + 1)}, 128)))
		req.Header.Set("X-Relay-Auth", testSecret)
		resp, err := tlsClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(b) != "ws-ack-"+rid[:8] {
			t.Fatalf("WS push %d unexpected: %d %q", i, resp.StatusCode, string(b))
		}
	}

	reqB, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoomB+"&req=98765432-0000-4000-8000-000000000000&wait=5", bytes.NewReader(bytes.Repeat([]byte{0x77}, 128)))
	reqB.Header.Set("X-Relay-Auth", testSecret)
	respB, err := tlsClient.Do(reqB)
	if err != nil {
		t.Fatal(err)
	}
	bB, _ := io.ReadAll(respB.Body)
	respB.Body.Close()
	if respB.StatusCode != http.StatusOK || string(bB) != "legacy-ack" {
		t.Fatalf("legacy push unexpected: %d %q", respB.StatusCode, string(bB))
	}

	wg.Wait()
	srv.closeAllWS(ctx)

	srv.mu.Lock()
	used := srv.usedBytes
	activeWS := srv.activeWSConns
	srv.mu.Unlock()
	if used != 0 || activeWS != 0 {
		t.Fatalf("expected clean shutdown used=0 activeWS=0, got used=%d activeWS=%d", used, activeWS)
	}
}

func TestWSReadLoopRateLimitsAckSpam(t *testing.T) {
	srv := newRelayServer(relayConfig{
		auth:            testSecret,
		wsAckRatePerSec: 1,
		wsAckBurst:      5,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}
	conn, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	ack, err := encodeWSAck("aaaaaaaa-1111-1111-1111-111111111111", []byte("spam"))
	if err != nil {
		t.Fatal(err)
	}
	var closeErr error
	for i := 0; i < 30; i++ {
		if werr := conn.Write(ctx, websocket.MessageBinary, ack); werr != nil {
			closeErr = werr
			break
		}
	}
	if closeErr == nil {
		_, _, closeErr = conn.Read(ctx)
	}
	if status := websocket.CloseStatus(closeErr); status != websocket.StatusPolicyViolation {
		t.Fatalf("expected StatusPolicyViolation (1008) on ACK flood, got status=%v err=%v", status, closeErr)
	}
}

func TestWSStreamingLargePayloadAndBudgetAccounting(t *testing.T) {
	// Global budget fits only 1x 2 MiB frame; streaming writer must NOT double-allocate or release early.
	const payloadSize = 2 * 1024 * 1024
	srv := newRelayServer(relayConfig{
		auth:           testSecret,
		maxBytes:       payloadSize,
		maxGlobalBytes: payloadSize,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}
	conn, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdr, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(payloadSize + 65536)
	defer conn.CloseNow()

	payload := bytes.Repeat([]byte{0x5A}, payloadSize)
	reqID := "12121212-3434-5656-7878-909090909090"
	pushDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req="+reqID+"&wait=5", bytes.NewReader(payload))
		req.Header.Set("X-Relay-Auth", testSecret)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			pushDone <- -1
			return
		}
		resp.Body.Close()
		pushDone <- resp.StatusCode
	}()

	_, raw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("WS read 2MiB failed: %v", err)
	}
	ft, kind, gotReq, gotPayload, err := decodeWSMessage(raw, payloadSize)
	if err != nil || ft != wsTypeFrame || kind != "image" || gotReq != reqID || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("2MiB mismatch: ft=%d kind=%s req=%s len=%d err=%v", ft, kind, gotReq, len(gotPayload), err)
	}
	ack, _ := encodeWSAck(reqID, []byte("ok-2m"))
	if err := conn.Write(ctx, websocket.MessageBinary, ack); err != nil {
		t.Fatal(err)
	}
	if code := <-pushDone; code != http.StatusOK {
		t.Fatalf("expected 200 on 2MiB push, got %d", code)
	}
	srv.mu.Lock()
	used := srv.usedBytes
	srv.mu.Unlock()
	if used != 0 {
		t.Fatalf("expected usedBytes=0 after 2MiB WS push, got %d", used)
	}
}

func TestWSPullConflictReconnectInFlightAndHeaderGuard(t *testing.T) {
	proxies, err := parseTrustedProxies("127.0.0.1,::1")
	if err != nil {
		t.Fatal(err)
	}
	srv := newRelayServer(relayConfig{
		auth:            testSecret,
		trustedProxies:  proxies,
		maxWSPerIP:      1,
		maxRoomInFlight: 2,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// SR-27: delimiter-flooded handshake header rejected with 400 before websocket.Accept.
	floodReq, _ := http.NewRequest("GET", ts.URL+"/v1/ws?room="+testRoom, nil)
	floodReq.Header.Set("X-Relay-Auth", testSecret)
	floodReq.Header.Set("Connection", "Upgrade")
	floodReq.Header.Set("Upgrade", "websocket")
	floodReq.Header.Set("Sec-WebSocket-Extensions", strings.Repeat(",", 32))
	floodResp, err := http.DefaultClient.Do(floodReq)
	if err != nil {
		t.Fatal(err)
	}
	floodResp.Body.Close()
	if floodResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on delimiter-flooded WS header, got %d", floodResp.StatusCode)
	}

	// SR-19: two distinct real client IPs behind trusted proxy each get maxWSPerIP=1.
	hdrA := http.Header{"X-Relay-Auth": []string{testSecret}, "X-Forwarded-For": []string{"203.0.113.1"}}
	hdrB := http.Header{"X-Relay-Auth": []string{testSecret}, "X-Forwarded-For": []string{"203.0.113.2"}}
	connA, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdrA, nil)
	if err != nil {
		t.Fatalf("client A dial failed: %v", err)
	}
	defer connA.CloseNow()
	connB, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoomB), hdrB, nil)
	if err != nil {
		t.Fatalf("client B behind trusted proxy should not share maxWSPerIP with A: %v", err)
	}
	defer connB.CloseNow()

	// SR-20: GET /v1/pull while WS active must return 409 Conflict.
	pullReq, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=1", nil)
	pullReq.Header.Set("X-Relay-Auth", testSecret)
	pullResp, err := http.DefaultClient.Do(pullReq)
	if err != nil {
		t.Fatal(err)
	}
	pullResp.Body.Close()
	if pullResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for /v1/pull while WS active, got %d", pullResp.StatusCode)
	}

	// SR-21: fill maxRoomInFlight=2 un-acked probes on connA, drop connA, reconnect connA2,
	// verify new probe is dispatched immediately AND old frame can still receive HTTP fallback ACK.
	oldProbeIDs := []string{"11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002"}
	for _, id := range oldProbeIDs {
		go func(rid string) {
			req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req="+rid+"&wait=5", bytes.NewReader(bytes.Repeat([]byte{1}, 40)))
			req.Header.Set("X-Relay-Auth", testSecret)
			req.Header.Set("X-Relay-Kind", "probe")
			if r, err := http.DefaultClient.Do(req); err == nil {
				r.Body.Close()
			}
		}(id)
	}
	for i := 0; i < 2; i++ {
		if _, _, err := connA.Read(ctx); err != nil {
			t.Fatalf("connA read probe %d: %v", i, err)
		}
	}
	_ = connA.Close(websocket.StatusGoingAway, "drop")

	// Wait briefly for slot release, then reconnect.
	var connA2 *websocket.Conn
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c, _, derr := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+testRoom), hdrA, nil)
		if derr == nil {
			connA2 = c
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if connA2 == nil {
		t.Fatal("failed to reconnect connA2")
	}
	defer connA2.CloseNow()

	newReqID := "22222222-0000-4000-8000-000000000003"
	newDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req="+newReqID+"&wait=5", bytes.NewReader(bytes.Repeat([]byte{2}, 40)))
		req.Header.Set("X-Relay-Auth", testSecret)
		req.Header.Set("X-Relay-Kind", "probe")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			newDone <- -1
			return
		}
		r.Body.Close()
		newDone <- r.StatusCode
	}()
	_, rawNew, err := connA2.Read(ctx)
	if err != nil {
		t.Fatalf("reconnected WS blocked by stale inFlight? err=%v", err)
	}
	_, _, gotNewID, _, err := decodeWSMessage(rawNew, defaultMaxBytes)
	if err != nil || gotNewID != newReqID {
		t.Fatalf("expected %s, got %s err=%v", newReqID, gotNewID, err)
	}
	newAck, _ := encodeWSAck(gotNewID, []byte("ok-new"))
	if err := connA2.Write(ctx, websocket.MessageBinary, newAck); err != nil {
		t.Fatal(err)
	}
	if code := <-newDone; code != http.StatusOK {
		t.Fatalf("expected 200 on new probe after reconnect, got %d", code)
	}

	// Verify HTTP fallback ACK still works for an un-acked frame from dropped connA.
	fallbackReq, _ := http.NewRequest("POST", ts.URL+"/v1/ack?room="+testRoom+"&req="+oldProbeIDs[0], strings.NewReader("late-ok"))
	fallbackReq.Header.Set("X-Relay-Auth", testSecret)
	fbResp, err := http.DefaultClient.Do(fallbackReq)
	if err != nil {
		t.Fatal(err)
	}
	fbResp.Body.Close()
	if fbResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 HTTP fallback ack for old frame, got %d", fbResp.StatusCode)
	}
}

func TestWSCloseAllRaceSafety(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret, maxWSPerIP: 64, ratePerSec: 1000, rateBurst: 1000})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	hdr := http.Header{"X-Relay-Auth": []string{testSecret}}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			rm := "a000000000000000000000000000000" + string(rune('0'+idx))
			c, _, err := dialWS(t, ctx, wsURLFromHTTP(ts.URL, "/v1/ws?room="+rm), hdr, nil)
			if err == nil {
				time.Sleep(15 * time.Millisecond)
				_ = c.CloseNow()
			}
		}(i)
	}
	time.Sleep(10 * time.Millisecond)
	closeCtx, closeCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer closeCancel()
	srv.closeAllWS(closeCtx)
	wg.Wait()
}
