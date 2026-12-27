package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	testRoom   = "0123456789abcdef0123456789abcdef"
	testSecret = "test-relay-secret-0123456789abcd"
)

func TestStartupValidationRejectsInsecureConfigs(t *testing.T) {
	// Missing auth must fail by default.
	if _, err := resolveAndValidateOptions(serverCLIOptions{listen: "127.0.0.1:18770"}); err == nil {
		t.Fatal("expected error when auth is missing")
	}
	// Short auth secret rejected.
	if _, err := resolveAndValidateOptions(serverCLIOptions{listen: "127.0.0.1:18770", auth: "short"}); err == nil {
		t.Fatal("expected error for short auth secret")
	}
	// Unauthenticated loopback rejected on wildcard and non-loopback addresses.
	for _, addr := range []string{"0.0.0.0:18770", "[::]:18770", ":18770", "192.0.2.10:18770", "localhost:18770"} {
		if _, err := resolveAndValidateOptions(serverCLIOptions{listen: addr, allowUnauthLoopback: true}); err == nil {
			t.Fatalf("expected error for unauthenticated listen %q", addr)
		}
	}
	// Unauthenticated loopback accepted on literal loopback IPv4/IPv6.
	for _, addr := range []string{"127.0.0.1:18770", "[::1]:18770"} {
		if _, err := resolveAndValidateOptions(serverCLIOptions{listen: addr, allowUnauthLoopback: true}); err != nil {
			t.Fatalf("unexpected error for %q: %v", addr, err)
		}
	}
	// Incomplete cert/key pair rejected.
	if _, err := resolveAndValidateOptions(serverCLIOptions{listen: "127.0.0.1:18770", auth: testSecret, certPath: "a.crt"}); err == nil {
		t.Fatal("expected error when key is missing")
	}
	// Auth file permissions and symlinks enforced.
	dir := t.TempDir()
	goodFile := filepath.Join(dir, "auth.secret")
	if err := os.WriteFile(goodFile, []byte(testSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := resolveAndValidateOptions(serverCLIOptions{listen: "127.0.0.1:18770", authFile: goodFile})
	if err != nil || got != testSecret {
		t.Fatalf("expected valid auth-file, got err=%v", err)
	}
	badPerm := filepath.Join(dir, "open.secret")
	if err := os.WriteFile(badPerm, []byte(testSecret), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveAndValidateOptions(serverCLIOptions{listen: "127.0.0.1:18770", authFile: badPerm}); err == nil {
		t.Fatal("expected error for world-readable auth file")
	}
	sym := filepath.Join(dir, "sym.secret")
	if err := os.Symlink(goodFile, sym); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveAndValidateOptions(serverCLIOptions{listen: "127.0.0.1:18770", authFile: sym}); err == nil {
		t.Fatal("expected error for symlink auth file")
	}
}

func TestMultiSANSelfSignedCert(t *testing.T) {
	cert, pin, err := makeSelfSigned([]string{"127.0.0.1", "::1", "relay.example.invalid", "relay.example.invalid", "203.0.113.10"})
	if err != nil {
		t.Fatalf("makeSelfSigned failed: %v", err)
	}
	if len(pin) != 64 {
		t.Fatalf("expected 64-hex pin, got %q", pin)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.IPAddresses) != 3 {
		t.Fatalf("expected 3 IP SANs, got %v", parsed.IPAddresses)
	}
	if len(parsed.DNSNames) != 1 || parsed.DNSNames[0] != "relay.example.invalid" {
		t.Fatalf("expected 1 DNS SAN, got %v", parsed.DNSNames)
	}
	if _, _, err := parseSANList(" , , "); err == nil {
		t.Fatal("expected error for empty SAN list")
	}
}

func TestRelayPushPullAckAndAuthOrdering(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	// Unauthenticated pull must fail with 401 and MUST NOT create a room.
	resp, err := http.Get(ts.URL + "/v1/pull?room=" + testRoom + "&wait=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	srv.mu.Lock()
	rooms := len(srv.rooms)
	srv.mu.Unlock()
	if rooms != 0 {
		t.Fatalf("expected 0 rooms after unauthorized pull, got %d", rooms)
	}

	// Offline receiver must return 503 BEFORE reading the request body.
	var bodyReads atomic.Int64
	unreadBody := &trackingReader{data: bytes.Repeat([]byte{0x42}, 1024), reads: &bodyReads}
	req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=11111111-1111-1111-1111-111111111111&wait=2", unreadBody)
	req.ContentLength = 1024
	req.Header.Set("X-Relay-Auth", testSecret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when offline, got %d", resp.StatusCode)
	}

	// Full pull -> push -> ack round-trip.
	pullDone := make(chan struct{})
	go func() {
		defer close(pullDone)
		pullReq, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=5", nil)
		pullReq.Header.Set("X-Relay-Auth", testSecret)
		r, err := http.DefaultClient.Do(pullReq)
		if err != nil {
			t.Errorf("pull error: %v", err)
			return
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Errorf("expected 200 on pull, got %d", r.StatusCode)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if len(body) != 64 {
			t.Errorf("expected 64 bytes, got %d", len(body))
			return
		}
		ackReq, _ := http.NewRequest("POST", ts.URL+"/v1/ack?room="+testRoom+"&req="+r.Header.Get("X-Relay-Req"), strings.NewReader("opaque-ack-bytes"))
		ackReq.Header.Set("Authorization", "Bearer "+testSecret)
		ar, err := http.DefaultClient.Do(ackReq)
		if err != nil {
			t.Errorf("ack error: %v", err)
			return
		}
		ar.Body.Close()
		if ar.StatusCode != http.StatusNoContent {
			t.Errorf("expected 204 on ack, got %d", ar.StatusCode)
		}
	}()

	time.Sleep(40 * time.Millisecond)

	pushReq, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=22222222-2222-2222-2222-222222222222&wait=5", bytes.NewReader(bytes.Repeat([]byte{0x55}, 64)))
	pushReq.Header.Set("X-Relay-Auth", testSecret)
	resp, err = http.DefaultClient.Do(pushReq)
	if err != nil {
		t.Fatal(err)
	}
	ackBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(ackBody) != "opaque-ack-bytes" {
		t.Fatalf("unexpected push response: %d %q", resp.StatusCode, string(ackBody))
	}
	<-pullDone

	srv.mu.Lock()
	used := srv.usedBytes
	srv.mu.Unlock()
	if used != 0 {
		t.Fatalf("expected usedBytes released to 0, got %d", used)
	}
}

type trackingReader struct {
	data  []byte
	pos   int
	reads *atomic.Int64
}

func (tr *trackingReader) Read(p []byte) (int, error) {
	tr.reads.Add(1)
	if tr.pos >= len(tr.data) {
		return 0, io.EOF
	}
	n := copy(p, tr.data[tr.pos:])
	tr.pos += n
	return n, nil
}

func TestRelayLatestWinsSupersedesOldImage(t *testing.T) {
	srv := newRelayServer(relayConfig{allowUnauthenticated: true})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	pull, _ := http.Get(ts.URL + "/v1/pull?room=" + testRoom + "&wait=1")
	pull.Body.Close()

	firstStatus := make(chan int, 1)
	go func() {
		r, err := http.Post(ts.URL+"/v1/push?room="+testRoom+"&req=aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa&wait=5", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte{1}, 64)))
		if err != nil {
			firstStatus <- -1
			return
		}
		r.Body.Close()
		firstStatus <- r.StatusCode
	}()

	time.Sleep(40 * time.Millisecond)

	secondDone := make(chan int, 1)
	go func() {
		r, err := http.Post(ts.URL+"/v1/push?room="+testRoom+"&req=bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb&wait=5", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte{2}, 64)))
		if err != nil {
			secondDone <- -1
			return
		}
		r.Body.Close()
		secondDone <- r.StatusCode
	}()

	if code := <-firstStatus; code != http.StatusConflict {
		t.Fatalf("expected first image 409 superseded, got %d", code)
	}

	p, err := http.Get(ts.URL + "/v1/pull?room=" + testRoom + "&wait=2")
	if err != nil {
		t.Fatal(err)
	}
	reqID := p.Header.Get("X-Relay-Req")
	body, _ := io.ReadAll(p.Body)
	p.Body.Close()
	if reqID != "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb" || body[0] != 2 {
		t.Fatalf("expected second frame, got req=%s byte=%d", reqID, body[0])
	}
	ar, err := http.Post(ts.URL+"/v1/ack?room="+testRoom+"&req="+reqID, "application/octet-stream", bytes.NewReader([]byte("ok")))
	if err != nil {
		t.Fatal(err)
	}
	ar.Body.Close()
	if code := <-secondDone; code != http.StatusOK {
		t.Fatalf("expected second image 200, got %d", code)
	}
	srv.mu.Lock()
	used := srv.usedBytes
	srv.mu.Unlock()
	if used != 0 {
		t.Fatalf("expected budget 0 after supersede+ack, got %d", used)
	}
}

func TestRelaySizeBoundariesAndProbeIsolation(t *testing.T) {
	srv := newRelayServer(relayConfig{auth: testSecret, maxBytes: 128, maxProbeBytes: 64})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	pullReq, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=1", nil)
	pullReq.Header.Set("X-Relay-Auth", testSecret)
	pull, _ := http.DefaultClient.Do(pullReq)
	pull.Body.Close()

	// Oversized image (129 > 128) rejected with 413.
	ovReq, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=cccccccc-cccc-cccc-cccc-cccccccccccc&wait=1", bytes.NewReader(bytes.Repeat([]byte{9}, 129)))
	ovReq.Header.Set("X-Relay-Auth", testSecret)
	resp, err := http.DefaultClient.Do(ovReq)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for image 129B, got %d", resp.StatusCode)
	}

	// Oversized probe (65 > 64) rejected with 413.
	prOv, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=cccccccc-cccc-cccc-cccc-cccccccccccd&wait=1", bytes.NewReader(bytes.Repeat([]byte{9}, 65)))
	prOv.Header.Set("X-Relay-Auth", testSecret)
	prOv.Header.Set("X-Relay-Kind", "probe")
	resp, err = http.DefaultClient.Do(prOv)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for probe 65B, got %d", resp.StatusCode)
	}

	// Exact boundary (128B image) + probe queued -> probe returned first without canceling image.
	imgDone := make(chan int, 1)
	go func() {
		r, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=dddddddd-dddd-dddd-dddd-dddddddddddd&wait=4", bytes.NewReader(bytes.Repeat([]byte{3}, 128)))
		r.Header.Set("X-Relay-Auth", testSecret)
		res, _ := http.DefaultClient.Do(r)
		res.Body.Close()
		imgDone <- res.StatusCode
	}()
	time.Sleep(30 * time.Millisecond)
	probeDone := make(chan int, 1)
	go func() {
		req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee&wait=4", bytes.NewReader(bytes.Repeat([]byte{4}, 48)))
		req.Header.Set("X-Relay-Auth", testSecret)
		req.Header.Set("X-Relay-Kind", "probe")
		r, _ := http.DefaultClient.Do(req)
		r.Body.Close()
		probeDone <- r.StatusCode
	}()
	time.Sleep(30 * time.Millisecond)

	p1Req, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=2", nil)
	p1Req.Header.Set("X-Relay-Auth", testSecret)
	p1, _ := http.DefaultClient.Do(p1Req)
	k1, r1 := p1.Header.Get("X-Relay-Kind"), p1.Header.Get("X-Relay-Req")
	p1.Body.Close()
	if k1 != "probe" {
		t.Fatalf("expected probe prioritized, got %s", k1)
	}
	ar1Req, _ := http.NewRequest("POST", ts.URL+"/v1/ack?room="+testRoom+"&req="+r1, bytes.NewReader([]byte("ok")))
	ar1Req.Header.Set("X-Relay-Auth", testSecret)
	ar1, _ := http.DefaultClient.Do(ar1Req)
	ar1.Body.Close()

	p2Req, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=2", nil)
	p2Req.Header.Set("X-Relay-Auth", testSecret)
	p2, _ := http.DefaultClient.Do(p2Req)
	k2, r2 := p2.Header.Get("X-Relay-Kind"), p2.Header.Get("X-Relay-Req")
	p2.Body.Close()
	if k2 != "image" {
		t.Fatalf("expected image next, got %s", k2)
	}
	ar2Req, _ := http.NewRequest("POST", ts.URL+"/v1/ack?room="+testRoom+"&req="+r2, bytes.NewReader([]byte("ok")))
	ar2Req.Header.Set("X-Relay-Auth", testSecret)
	ar2, _ := http.DefaultClient.Do(ar2Req)
	ar2.Body.Close()

	if <-probeDone != 200 || <-imgDone != 200 {
		t.Fatalf("expected both probe and exact-limit image to succeed")
	}
}

func TestRelayGlobalBudgetAndCancelReleasesResources(t *testing.T) {
	srv := newRelayServer(relayConfig{
		auth:            testSecret,
		maxBytes:        1024,
		maxGlobalBytes:  256,
		maxActiveImages: 2,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	pullReq, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=1", nil)
	pullReq.Header.Set("X-Relay-Auth", testSecret)
	p, _ := http.DefaultClient.Do(pullReq)
	p.Body.Close()

	// Exceeding global budget with Content-Length > 256 returns 503.
	bigReq, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=ffffffff-1111-1111-1111-111111111111&wait=2", bytes.NewReader(bytes.Repeat([]byte{7}, 300)))
	bigReq.Header.Set("X-Relay-Auth", testSecret)
	r, err := http.DefaultClient.Do(bigReq)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when global budget exceeded, got %d", r.StatusCode)
	}

	// Cancel a queued upload and verify budget and upload slots return to zero.
	ctx, cancel := context.WithCancel(context.Background())
	pushDone := make(chan struct{})
	go func() {
		defer close(pushDone)
		req, _ := http.NewRequestWithContext(ctx, "POST", ts.URL+"/v1/push?room="+testRoom+"&req=ffffffff-2222-2222-2222-222222222222&wait=5", bytes.NewReader(bytes.Repeat([]byte{8}, 200)))
		req.Header.Set("X-Relay-Auth", testSecret)
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	<-pushDone
	time.Sleep(80 * time.Millisecond)

	srv.mu.Lock()
	used := srv.usedBytes
	active := srv.activeImageUploads
	srv.mu.Unlock()
	if used != 0 || active != 0 {
		t.Fatalf("expected resources released after cancel, used=%d active=%d", used, active)
	}
}

func TestRelayStatusBucketIsolatedAndTrustedProxyXFF(t *testing.T) {
	// 1. Exhausting /v1/status must NOT starve authenticated /v1/pull or /v1/push.
	srv := newRelayServer(relayConfig{
		auth:       testSecret,
		ratePerSec: 1,
		rateBurst:  2,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	for i := 0; i < 5; i++ {
		r, err := http.Get(ts.URL + "/v1/status")
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if i < 2 && r.StatusCode != http.StatusOK {
			t.Fatalf("expected status 200 on req %d, got %d", i, r.StatusCode)
		}
		if i >= 2 && r.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("expected status 429 on req %d, got %d", i, r.StatusCode)
		}
	}
	pullReq, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=1", nil)
	pullReq.Header.Set("X-Relay-Auth", testSecret)
	pullResp, err := http.DefaultClient.Do(pullReq)
	if err != nil {
		t.Fatal(err)
	}
	pullResp.Body.Close()
	if pullResp.StatusCode != http.StatusNoContent {
		t.Fatalf("authenticated /v1/pull starved by /v1/status flood: got %d", pullResp.StatusCode)
	}

	// Wrong-auth floods also must NOT starve authenticated bucket.
	for i := 0; i < 5; i++ {
		badReq, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=1", nil)
		badReq.Header.Set("X-Relay-Auth", "wrong-secret-0123456789")
		br, err := http.DefaultClient.Do(badReq)
		if err != nil {
			t.Fatal(err)
		}
		br.Body.Close()
	}
	pullReq2, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=1", nil)
	pullReq2.Header.Set("X-Relay-Auth", testSecret)
	pullResp2, err := http.DefaultClient.Do(pullReq2)
	if err != nil {
		t.Fatal(err)
	}
	pullResp2.Body.Close()
	if pullResp2.StatusCode != http.StatusNoContent {
		t.Fatalf("authenticated /v1/pull starved by unauth flood: got %d", pullResp2.StatusCode)
	}

	// 2. Trusted proxy mode parses X-Forwarded-For from right to left and blocks prepended spoofing.
	proxies, err := parseTrustedProxies("127.0.0.1,::1")
	if err != nil {
		t.Fatal(err)
	}
	psrv := newRelayServer(relayConfig{
		auth:           testSecret,
		trustedProxies: proxies,
		ratePerSec:     1,
		rateBurst:      1,
	})
	pts := httptest.NewServer(psrv.handler())
	defer pts.Close()

	doStatus := func(xff string) int {
		req, _ := http.NewRequest("GET", pts.URL+"/v1/status", nil)
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := doStatus("198.51.100.1, 203.0.113.10"); code != http.StatusOK {
		t.Fatalf("expected 200 for client 203.0.113.10, got %d", code)
	}
	// Spoofing left-most XFF must NOT bypass the bucket for 203.0.113.10.
	if code := doStatus("198.51.100.99, 203.0.113.10"); code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 despite spoofed left XFF, got %d", code)
	}
	// A distinct real client behind the same trusted proxy gets its own bucket.
	if code := doStatus("203.0.113.11"); code != http.StatusOK {
		t.Fatalf("expected 200 for distinct client 203.0.113.11, got %d", code)
	}
	if _, err := parseTrustedProxies("not-an-ip"); err == nil {
		t.Fatal("expected error for invalid trusted proxy")
	}
}

func TestRelayBudgetWaitsForActiveHTTPWriterOnLatestWins(t *testing.T) {
	srv := newRelayServer(relayConfig{
		auth:           testSecret,
		maxBytes:       1024,
		maxGlobalBytes: 1024,
	})
	now := srv.cfg.now()
	f := &pendingFrame{
		req:      "11111111-1111-1111-1111-111111111111",
		kind:     "image",
		data:     bytes.Repeat([]byte{0x42}, 512),
		bytes:    512,
		enqueued: now,
		ackCh:    make(chan ackResult, 1),
		cancelCh: make(chan struct{}),
	}
	srv.mu.Lock()
	srv.usedBytes = 512
	rm, err := srv.getRoomLocked(testRoom, now, true)
	if err != nil {
		srv.mu.Unlock()
		t.Fatal(err)
	}
	rm.inFlight[f.req] = f
	f.writers = 1 // Simulated active writePulledFrame holding f.data.
	srv.mu.Unlock()

	// Latest-wins removes f from inFlight and releases its slot, but MUST keep bytes accounted until writer finishes.
	srv.mu.Lock()
	delete(rm.inFlight, f.req)
	f.supersede()
	srv.releaseFrameSlotLocked(f)
	usedWhileWriting := srv.usedBytes
	srv.mu.Unlock()
	if usedWhileWriting != 512 {
		t.Fatalf("expected usedBytes to stay 512 while writer is active, got %d", usedWhileWriting)
	}

	srv.finishFrameWrite(f)
	srv.mu.Lock()
	usedAfter := srv.usedBytes
	srv.mu.Unlock()
	if usedAfter != 0 {
		t.Fatalf("expected usedBytes 0 after writer finishes, got %d", usedAfter)
	}
}

func TestRelayRateLimitIgnoresSpoofedForwardedFor(t *testing.T) {
	srv := newRelayServer(relayConfig{
		auth:       testSecret,
		ratePerSec: 1,
		rateBurst:  2,
		maxClients: 2,
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	var statuses []int
	for i := 0; i < 4; i++ {
		req, _ := http.NewRequest("GET", ts.URL+"/v1/status", nil)
		// Attempt to spoof a different IP on every request.
		req.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i)))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		statuses = append(statuses, resp.StatusCode)
	}
	if statuses[0] != 200 || statuses[1] != 200 || statuses[2] != http.StatusTooManyRequests {
		t.Fatalf("expected rate limit 429 ignoring X-Forwarded-For, got %v", statuses)
	}
}

func TestRelayOfflineDuringUploadAndLongPollTimeout(t *testing.T) {
	clockMu := sync.Mutex{}
	fakeNow := time.Unix(1_700_000_000, 0)
	srv := newRelayServer(relayConfig{
		auth:         testSecret,
		macOnlineTTL: 150 * time.Millisecond,
		now: func() time.Time {
			clockMu.Lock()
			defer clockMu.Unlock()
			return fakeNow
		},
	})
	ts := httptest.NewServer(srv.handler())
	defer ts.Close()

	// Pull marks receiver online, then long-poll returns 204 after short wait=1.
	pr, _ := http.NewRequest("GET", ts.URL+"/v1/pull?room="+testRoom+"&wait=1", nil)
	pr.Header.Set("X-Relay-Auth", testSecret)
	resp, err := http.DefaultClient.Do(pr)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on long-poll timeout, got %d", resp.StatusCode)
	}

	// Receiver goes offline during streaming upload body -> re-check must return 503 and release bytes.
	pipeR, pipeW := io.Pipe()
	go func() {
		_, _ = pipeW.Write(bytes.Repeat([]byte{0x11}, 32))
		clockMu.Lock()
		fakeNow = fakeNow.Add(time.Second)
		clockMu.Unlock()
		_, _ = pipeW.Write(bytes.Repeat([]byte{0x22}, 32))
		_ = pipeW.Close()
	}()
	req, _ := http.NewRequest("POST", ts.URL+"/v1/push?room="+testRoom+"&req=99999999-1111-1111-1111-111111111111&wait=1", pipeR)
	req.Header.Set("X-Relay-Auth", testSecret)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when receiver expires during upload, got %d", resp.StatusCode)
	}
	srv.mu.Lock()
	used := srv.usedBytes
	srv.mu.Unlock()
	if used != 0 {
		t.Fatalf("expected usedBytes 0 after offline-during-upload rejection, got %d", used)
	}
}
