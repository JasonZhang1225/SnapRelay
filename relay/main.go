package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultMaxBytes          = 32 * 1024 * 1024
	defaultMaxProbeBytes     = 64 * 1024
	defaultMaxAckBytes       = 4096
	defaultMaxGlobalBytes    = 96 * 1024 * 1024
	defaultMaxRooms          = 64
	defaultMaxActiveImages   = 8
	defaultMaxActiveProbes   = 16
	defaultMaxRoomImages     = 2
	defaultMaxSourceInFlight = 16
	defaultRatePerSec        = 60.0
	defaultRateBurst         = 120.0
	defaultMaxClients        = 4096
	defaultClientIdleTTL     = 5 * time.Minute
	minAuthSecretLen         = 16
	macOnlineTTL             = 35 * time.Second
	frameTTL                 = 20 * time.Second
	roomIdleTTL              = 5 * time.Minute
	maxProbeQueue            = 4
	maxPullWaitSec           = 25
	maxPushWaitSec           = 50
	defaultMaxWSConns        = 128
	defaultMaxWSPerIP        = 8
	defaultMaxWSReadBytes    = 16 * 1024
	defaultMaxRoomInFlight   = 16
	defaultWSPingInterval    = 25 * time.Second
	defaultWSPongTimeout     = 10 * time.Second
	defaultWSWriteTimeout    = 30 * time.Second
)

type relayConfig struct {
	auth                 string
	allowUnauthenticated bool
	maxBytes             int64
	maxProbeBytes        int64
	maxGlobalBytes       int64
	maxRooms             int
	maxActiveImages      int
	maxActiveProbes      int
	maxRoomImages        int
	maxSourceInFlight    int
	maxWSConns           int
	maxWSPerIP           int
	maxWSReadBytes       int64
	maxRoomInFlight      int
	wsPingInterval       time.Duration
	wsPongTimeout        time.Duration
	wsWriteTimeout       time.Duration
	ratePerSec           float64
	rateBurst            float64
	wsAckRatePerSec      float64
	wsAckBurst           float64
	trustedProxies       []netip.Prefix
	maxClients           int
	clientIdleTTL        time.Duration
	macOnlineTTL         time.Duration
	frameTTL             time.Duration
	roomIdleTTL          time.Duration
	readHeaderTimeout    time.Duration
	uploadReadTimeout    time.Duration
	ackReadTimeout       time.Duration
	waitWriteMargin      time.Duration
	idleTimeout          time.Duration
	maxPullWaitSec       int
	maxPushWaitSec       int
	now                  func() time.Time
}

func (c relayConfig) withDefaults() relayConfig {
	if c.maxBytes <= 0 {
		c.maxBytes = defaultMaxBytes
	}
	if c.maxProbeBytes <= 0 {
		c.maxProbeBytes = defaultMaxProbeBytes
	}
	if c.maxProbeBytes > c.maxBytes {
		c.maxProbeBytes = c.maxBytes
	}
	if c.maxGlobalBytes <= 0 {
		c.maxGlobalBytes = defaultMaxGlobalBytes
	}
	if c.maxRooms <= 0 {
		c.maxRooms = defaultMaxRooms
	}
	if c.maxActiveImages <= 0 {
		c.maxActiveImages = defaultMaxActiveImages
	}
	if c.maxActiveProbes <= 0 {
		c.maxActiveProbes = defaultMaxActiveProbes
	}
	if c.maxRoomImages <= 0 {
		c.maxRoomImages = defaultMaxRoomImages
	}
	if c.maxSourceInFlight <= 0 {
		c.maxSourceInFlight = defaultMaxSourceInFlight
	}
	if c.maxWSConns <= 0 {
		c.maxWSConns = defaultMaxWSConns
	}
	if c.maxWSPerIP <= 0 {
		c.maxWSPerIP = defaultMaxWSPerIP
	}
	if c.maxWSReadBytes <= 0 {
		c.maxWSReadBytes = defaultMaxWSReadBytes
	}
	if c.maxRoomInFlight <= 0 {
		c.maxRoomInFlight = defaultMaxRoomInFlight
	}
	if c.wsPingInterval <= 0 {
		c.wsPingInterval = defaultWSPingInterval
	}
	if c.wsPongTimeout <= 0 {
		c.wsPongTimeout = defaultWSPongTimeout
	}
	if c.wsWriteTimeout <= 0 {
		c.wsWriteTimeout = defaultWSWriteTimeout
	}
	if c.ratePerSec <= 0 {
		c.ratePerSec = defaultRatePerSec
	}
	if c.rateBurst <= 0 {
		c.rateBurst = defaultRateBurst
	}
	if c.wsAckRatePerSec <= 0 {
		c.wsAckRatePerSec = c.ratePerSec
	}
	if c.wsAckBurst <= 0 {
		c.wsAckBurst = c.rateBurst
	}
	if c.maxClients <= 0 {
		c.maxClients = defaultMaxClients
	}
	if c.clientIdleTTL <= 0 {
		c.clientIdleTTL = defaultClientIdleTTL
	}
	if c.macOnlineTTL <= 0 {
		c.macOnlineTTL = macOnlineTTL
	}
	if c.frameTTL <= 0 {
		c.frameTTL = frameTTL
	}
	if c.roomIdleTTL <= 0 {
		c.roomIdleTTL = roomIdleTTL
	}
	if c.readHeaderTimeout <= 0 {
		c.readHeaderTimeout = 5 * time.Second
	}
	if c.uploadReadTimeout <= 0 {
		c.uploadReadTimeout = 40 * time.Second
	}
	if c.ackReadTimeout <= 0 {
		c.ackReadTimeout = 10 * time.Second
	}
	if c.waitWriteMargin <= 0 {
		c.waitWriteMargin = 10 * time.Second
	}
	if c.idleTimeout <= 0 {
		c.idleTimeout = 75 * time.Second
	}
	if c.maxPullWaitSec <= 0 {
		c.maxPullWaitSec = maxPullWaitSec
	}
	if c.maxPushWaitSec <= 0 {
		c.maxPushWaitSec = maxPushWaitSec
	}
	if c.now == nil {
		c.now = time.Now
	}
	return c
}

type serverCLIOptions struct {
	listen              string
	auth                string
	authFile            string
	allowUnauthLoopback bool
	trustedProxies      string
	certPath            string
	keyPath             string
	selfSigned          bool
	san                 string
}

func parseTrustedProxies(raw string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, item := range strings.Split(raw, ",") {
		h := strings.TrimSpace(item)
		if h == "" {
			continue
		}
		if strings.Contains(h, "/") {
			p, err := netip.ParsePrefix(h)
			if err != nil {
				return nil, fmt.Errorf("invalid trusted proxy CIDR %q: %w", h, err)
			}
			addr := p.Addr().Unmap()
			if addr != p.Addr() {
				bits := p.Bits() - 96
				if bits < 0 {
					return nil, fmt.Errorf("invalid IPv4-mapped trusted proxy CIDR %q", h)
				}
				p = netip.PrefixFrom(addr, bits)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(h)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy IP %q: %w", h, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

func isConcreteLoopbackListen(listen string) bool {
	host, portStr, err := net.SplitHostPort(listen)
	if err != nil {
		return false
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func readAuthFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("auth file must not be a symlink")
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("auth file must be a regular file")
	}
	// Permit 0600 or 0640 (root:service-group); reject group-write and any world bits.
	if info.Mode().Perm()&0o027 != 0 {
		return "", fmt.Errorf("auth file permissions %04o are too open (expected 0600 or 0640)", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(raw)), nil
}

func resolveAndValidateOptions(opts serverCLIOptions) (string, error) {
	if strings.TrimSpace(opts.certPath) != "" || strings.TrimSpace(opts.keyPath) != "" {
		if opts.selfSigned {
			return "", errors.New("cannot combine -self-signed with -cert/-key")
		}
		if strings.TrimSpace(opts.certPath) == "" || strings.TrimSpace(opts.keyPath) == "" {
			return "", errors.New("both -cert and -key must be specified together")
		}
	}
	if _, _, err := net.SplitHostPort(opts.listen); err != nil {
		return "", fmt.Errorf("invalid -listen address %q: %w", opts.listen, err)
	}
	if _, err := parseTrustedProxies(opts.trustedProxies); err != nil {
		return "", err
	}
	secret := strings.TrimSpace(opts.auth)
	if strings.TrimSpace(opts.authFile) != "" {
		if secret != "" {
			return "", errors.New("specify only one of -auth/SNAPRELAY_RELAY_AUTH or -auth-file")
		}
		var err error
		secret, err = readAuthFile(opts.authFile)
		if err != nil {
			return "", fmt.Errorf("failed reading -auth-file: %w", err)
		}
	}
	if secret == "" {
		if !opts.allowUnauthLoopback {
			return "", errors.New("refusing to start without authentication (set -auth-file or SNAPRELAY_RELAY_AUTH)")
		}
		if !isConcreteLoopbackListen(opts.listen) {
			return "", errors.New("-allow-unauthenticated-loopback requires a concrete loopback IP (127.0.0.1 or ::1)")
		}
		return "", nil
	}
	if len(secret) < minAuthSecretLen {
		return "", fmt.Errorf("relay auth secret must be at least %d characters", minAuthSecretLen)
	}
	return secret, nil
}

type pendingFrame struct {
	req          string
	kind         string // "image" or "probe"
	data         []byte
	bytes        int64
	enqueued     time.Time
	ackCh        chan ackResult
	cancelCh     chan struct{}
	once         sync.Once
	wsClient     *wsClient
	slotReleased bool
	writers      int
	released     bool
}

func (f *pendingFrame) supersede() {
	f.once.Do(func() { close(f.cancelCh) })
}

type ackResult struct {
	data      []byte
	errStatus int
	errMsg    string
}

type pullWaiter struct {
	ch chan *pendingFrame
}

type roomState struct {
	lastPull           time.Time
	lastActivity       time.Time
	waiter             *pullWaiter
	ws                 *wsClient
	imageSlot          *pendingFrame
	probes             []*pendingFrame
	inFlight           map[string]*pendingFrame
	activeImageUploads int
}

type clientBucket struct {
	tokens   float64
	lastSeen time.Time
	inFlight int
}

type relayServer struct {
	cfg                relayConfig
	mu                 sync.Mutex
	rooms              map[string]*roomState
	usedBytes          int64
	activeImageUploads int
	activeProbeUploads int
	clients            map[string]*clientBucket
	statusClients      map[string]*clientBucket
	unauthClients      map[string]*clientBucket
	activeWS           map[*wsClient]struct{}
	activeWSConns      int
	wsPerIP            map[string]int
	nextWSID           uint64
	shuttingDown       bool
	wsWG               sync.WaitGroup
}

func newRelayServer(cfg relayConfig) *relayServer {
	cfg = cfg.withDefaults()
	return &relayServer{
		cfg:           cfg,
		rooms:         make(map[string]*roomState),
		clients:       make(map[string]*clientBucket),
		statusClients: make(map[string]*clientBucket),
		unauthClients: make(map[string]*clientBucket),
		activeWS:      make(map[*wsClient]struct{}),
		wsPerIP:       make(map[string]int),
	}
}

func validHexRoom(s string) bool {
	if len(s) != 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func validReqID(s string) bool {
	if len(s) < 8 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-') {
			return false
		}
	}
	return true
}

func parseWait(raw string, def, max int) int {
	if raw == "" {
		if def > max {
			return max
		}
		return def
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		if def > max {
			return max
		}
		return def
	}
	if v < 1 {
		return 1
	}
	if v > max {
		return max
	}
	return v
}

func (s *relayServer) isTrustedProxy(addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range s.cfg.trustedProxies {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (s *relayServer) sourceIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		if r.RemoteAddr == "" {
			return "unknown"
		}
		host = r.RemoteAddr
	}
	if len(s.cfg.trustedProxies) == 0 {
		// By default, never trust arbitrary X-Forwarded-For or X-Real-IP headers.
		return host
	}
	remoteAddr, err := netip.ParseAddr(host)
	if err != nil || !s.isTrustedProxy(remoteAddr) {
		return host
	}
	xffValues := r.Header.Values("X-Forwarded-For")
	if len(xffValues) == 0 {
		return remoteAddr.Unmap().String()
	}
	raw := strings.Join(xffValues, ",")
	parts := strings.Split(raw, ",")
	var leftmostValid netip.Addr
	haveValid := false
	for i := len(parts) - 1; i >= 0; i-- {
		token := strings.TrimSpace(parts[i])
		if token == "" {
			continue
		}
		hop, err := netip.ParseAddr(token)
		if err != nil {
			// Stop at malformed entries; fall back to remote peer if rightmost hop is invalid.
			break
		}
		hop = hop.Unmap()
		leftmostValid = hop
		haveValid = true
		if !s.isTrustedProxy(hop) {
			return hop.String()
		}
	}
	if haveValid {
		return leftmostValid.String()
	}
	return remoteAddr.Unmap().String()
}

func (s *relayServer) gcBucketTableLocked(table map[string]*clientBucket, now time.Time) {
	if len(table) < s.cfg.maxClients/2 && len(table) < 64 {
		return
	}
	for ip, b := range table {
		if b.inFlight == 0 && now.Sub(b.lastSeen) > s.cfg.clientIdleTTL {
			delete(table, ip)
		}
	}
}

func (s *relayServer) acquireBucketLocked(table map[string]*clientBucket, ip string, now time.Time, trackInFlight bool) bool {
	s.gcBucketTableLocked(table, now)
	b, ok := table[ip]
	if !ok {
		if len(table) >= s.cfg.maxClients {
			var oldestKey string
			var oldestTime time.Time
			for k, v := range table {
				if v.inFlight == 0 && (oldestKey == "" || v.lastSeen.Before(oldestTime)) {
					oldestKey = k
					oldestTime = v.lastSeen
				}
			}
			if oldestKey == "" {
				return false
			}
			delete(table, oldestKey)
		}
		b = &clientBucket{tokens: s.cfg.rateBurst, lastSeen: now}
		table[ip] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * s.cfg.ratePerSec
			if b.tokens > s.cfg.rateBurst {
				b.tokens = s.cfg.rateBurst
			}
		}
		b.lastSeen = now
	}
	if b.tokens < 1.0 || (trackInFlight && b.inFlight >= s.cfg.maxSourceInFlight) {
		return false
	}
	b.tokens -= 1.0
	if trackInFlight {
		b.inFlight++
	}
	return true
}

func (s *relayServer) acquireStatusClient(r *http.Request) bool {
	ip := s.sourceIP(r)
	now := s.cfg.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acquireBucketLocked(s.statusClients, ip, now, false)
}

func (s *relayServer) acquireUnauthClient(r *http.Request) bool {
	ip := s.sourceIP(r)
	now := s.cfg.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.acquireBucketLocked(s.unauthClients, ip, now, false)
}

func (s *relayServer) acquireClient(r *http.Request) (string, bool) {
	ip := s.sourceIP(r)
	now := s.cfg.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.acquireBucketLocked(s.clients, ip, now, true) {
		return "", false
	}
	return ip, true
}

func (s *relayServer) releaseClient(ip string) {
	if ip == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if b, ok := s.clients[ip]; ok {
		if b.inFlight > 0 {
			b.inFlight--
		}
		b.lastSeen = s.cfg.now()
	}
}

func (s *relayServer) authorize(r *http.Request) bool {
	if s.cfg.auth == "" {
		return s.cfg.allowUnauthenticated
	}
	got := r.Header.Get("X-Relay-Auth")
	if got == "" {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "Bearer ") {
			got = strings.TrimPrefix(auth, "Bearer ")
		}
	}
	if len(got) != len(s.cfg.auth) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.cfg.auth)) == 1
}

func (s *relayServer) maybeReleaseFrameBytesLocked(f *pendingFrame) {
	if f == nil || f.released || !f.slotReleased || f.writers > 0 {
		return
	}
	f.released = true
	s.usedBytes -= f.bytes
	if s.usedBytes < 0 {
		s.usedBytes = 0
	}
}

func (s *relayServer) releaseFrameSlotLocked(f *pendingFrame) {
	if f == nil || f.slotReleased {
		return
	}
	f.slotReleased = true
	s.maybeReleaseFrameBytesLocked(f)
}

func (s *relayServer) finishFrameWrite(f *pendingFrame) {
	if f == nil {
		return
	}
	s.mu.Lock()
	if f.writers > 0 {
		f.writers--
	}
	s.maybeReleaseFrameBytesLocked(f)
	s.mu.Unlock()
}

func (s *relayServer) reserveBytes(n int64) bool {
	if n <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.usedBytes+n > s.cfg.maxGlobalBytes {
		return false
	}
	s.usedBytes += n
	return true
}

func (s *relayServer) releaseBytes(n int64) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.usedBytes -= n
	if s.usedBytes < 0 {
		s.usedBytes = 0
	}
}

func (s *relayServer) isRoomOnlineLocked(rm *roomState, now time.Time) bool {
	if rm == nil {
		return false
	}
	if rm.ws != nil || rm.waiter != nil {
		return true
	}
	return !rm.lastPull.IsZero() && now.Sub(rm.lastPull) <= s.cfg.macOnlineTTL
}

func (s *relayServer) gcLocked(now time.Time) {
	for id, rm := range s.rooms {
		if rm.imageSlot != nil && now.Sub(rm.imageSlot.enqueued) > s.cfg.frameTTL {
			old := rm.imageSlot
			rm.imageSlot = nil
			old.supersede()
			s.releaseFrameSlotLocked(old)
		}
		kept := rm.probes[:0]
		for _, p := range rm.probes {
			if now.Sub(p.enqueued) <= s.cfg.frameTTL {
				kept = append(kept, p)
			} else {
				p.supersede()
				s.releaseFrameSlotLocked(p)
			}
		}
		rm.probes = kept
		if rm.ws == nil && rm.waiter == nil && rm.imageSlot == nil && len(rm.probes) == 0 &&
			len(rm.inFlight) == 0 && rm.activeImageUploads == 0 &&
			now.Sub(rm.lastActivity) > s.cfg.roomIdleTTL {
			delete(s.rooms, id)
		}
	}
}

func (s *relayServer) getRoomLocked(id string, now time.Time, create bool) (*roomState, error) {
	s.gcLocked(now)
	if rm, ok := s.rooms[id]; ok {
		rm.lastActivity = now
		return rm, nil
	}
	if !create {
		return nil, errors.New("room not active")
	}
	if len(s.rooms) >= s.cfg.maxRooms {
		return nil, errors.New("too many rooms")
	}
	rm := &roomState{
		lastActivity: now,
		inFlight:     make(map[string]*pendingFrame),
	}
	s.rooms[id] = rm
	return rm, nil
}

func (s *relayServer) popLocked(rm *roomState, now time.Time) *pendingFrame {
	// Prioritize small probe frames ahead of queued image blobs so health checks stay responsive.
	for len(rm.probes) > 0 {
		f := rm.probes[0]
		rm.probes = rm.probes[1:]
		if now.Sub(f.enqueued) <= s.cfg.frameTTL {
			return f
		}
		f.supersede()
		s.releaseFrameSlotLocked(f)
	}
	if rm.imageSlot != nil {
		f := rm.imageSlot
		rm.imageSlot = nil
		if now.Sub(f.enqueued) <= s.cfg.frameTTL {
			return f
		}
		f.supersede()
		s.releaseFrameSlotLocked(f)
	}
	return nil
}

func (s *relayServer) withStatusLimits(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.acquireStatusClient(r) {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too many requests", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func (s *relayServer) withAuthAndLimits(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorize(r) {
			if !s.acquireUnauthClient(r) {
				w.Header().Set("Retry-After", "1")
				http.Error(w, "Too many requests", http.StatusTooManyRequests)
				return
			}
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		ip, ok := s.acquireClient(r)
		if !ok {
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too many requests", http.StatusTooManyRequests)
			return
		}
		defer s.releaseClient(ip)
		next(w, r)
	}
}

func (s *relayServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", s.withStatusLimits(s.handleStatus))
	mux.HandleFunc("GET /v1/ws", s.handleWS)
	mux.HandleFunc("GET /v1/pull", s.withAuthAndLimits(s.handlePull))
	mux.HandleFunc("POST /v1/push", s.withAuthAndLimits(s.handlePush))
	mux.HandleFunc("POST /v1/ack", s.withAuthAndLimits(s.handleAck))
	return mux
}

func (s *relayServer) setDeadlines(w http.ResponseWriter, readAfter, writeAfter time.Duration) {
	rc := http.NewResponseController(w)
	now := time.Now()
	if readAfter > 0 {
		_ = rc.SetReadDeadline(now.Add(readAfter))
	}
	if writeAfter > 0 {
		_ = rc.SetWriteDeadline(now.Add(writeAfter))
	}
}

func (s *relayServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.setDeadlines(w, 5*time.Second, 5*time.Second)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(`{"ok":true,"v":1,"ws":true}` + "\n"))
}

func (s *relayServer) handlePull(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	room := r.URL.Query().Get("room")
	if !validHexRoom(room) {
		http.Error(w, "Invalid room", http.StatusBadRequest)
		return
	}
	waitSec := parseWait(r.URL.Query().Get("wait"), 20, s.cfg.maxPullWaitSec)
	// Keep read deadline aligned with the full long-poll wait so net/http backgroundRead
	// does not prematurely cancel r.Context() after 5s.
	waitDeadline := time.Duration(waitSec)*time.Second + s.cfg.waitWriteMargin
	s.setDeadlines(w, waitDeadline, waitDeadline)
	now := s.cfg.now()

	s.mu.Lock()
	rm, err := s.getRoomLocked(room, now, true)
	if err != nil {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Room capacity reached", http.StatusServiceUnavailable)
		return
	}
	if rm.ws != nil {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		http.Error(w, "WebSocket receiver active", http.StatusConflict)
		return
	}
	rm.lastPull = now
	if f := s.popLocked(rm, now); f != nil {
		rm.inFlight[f.req] = f
		f.writers++
		s.mu.Unlock()
		defer s.finishFrameWrite(f)
		writePulledFrame(w, f)
		return
	}
	if rm.waiter != nil {
		select {
		case rm.waiter.ch <- nil:
		default:
		}
		close(rm.waiter.ch)
	}
	waiter := &pullWaiter{ch: make(chan *pendingFrame, 1)}
	rm.waiter = waiter
	s.mu.Unlock()

	timer := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer timer.Stop()

	select {
	case f, ok := <-waiter.ch:
		if !ok || f == nil {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		defer s.finishFrameWrite(f)
		writePulledFrame(w, f)
	case <-timer.C:
		s.mu.Lock()
		if rm.waiter == waiter {
			rm.waiter = nil
			s.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.mu.Unlock()
		// A push or replacement already claimed this waiter; drain the channel so no frame is dropped.
		if f, ok := <-waiter.ch; ok && f != nil {
			defer s.finishFrameWrite(f)
			writePulledFrame(w, f)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	case <-r.Context().Done():
		s.mu.Lock()
		if rm.waiter == waiter {
			rm.waiter = nil
			s.mu.Unlock()
			return
		}
		s.mu.Unlock()
		if f, ok := <-waiter.ch; ok && f != nil {
			s.finishFrameWrite(f)
			s.failInFlightFrame(rm, f, http.StatusServiceUnavailable, "Receiver disconnected")
		}
	}
}

func writePulledFrame(w http.ResponseWriter, f *pendingFrame) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Relay-Req", f.req)
	w.Header().Set("X-Relay-Kind", f.kind)
	w.Header().Set("Content-Length", strconv.Itoa(len(f.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(f.data)
}

func (s *relayServer) handlePush(w http.ResponseWriter, r *http.Request) {
	// 1. Authenticate strictly before touching room state or reading request body.
	if !s.authorize(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	room := r.URL.Query().Get("room")
	req := r.URL.Query().Get("req")
	if !validHexRoom(room) || !validReqID(req) {
		http.Error(w, "Invalid parameters", http.StatusBadRequest)
		return
	}
	kind := r.Header.Get("X-Relay-Kind")
	if kind != "probe" {
		kind = "image"
	}
	limit := s.cfg.maxBytes
	if kind == "probe" {
		limit = s.cfg.maxProbeBytes
	}
	if r.ContentLength > limit {
		http.Error(w, "Payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	if r.ContentLength >= 0 && r.ContentLength < 32 {
		http.Error(w, "Envelope too short", http.StatusBadRequest)
		return
	}
	waitSec := parseWait(r.URL.Query().Get("wait"), 20, s.cfg.maxPushWaitSec)
	s.setDeadlines(w, s.cfg.uploadReadTimeout, s.cfg.uploadReadTimeout+s.cfg.waitWriteMargin)

	// 2. Check receiver availability and reserve upload slot BEFORE reading request body.
	now := s.cfg.now()
	s.mu.Lock()
	rm, err := s.getRoomLocked(room, now, false)
	if err != nil || !s.isRoomOnlineLocked(rm, now) {
		s.mu.Unlock()
		http.Error(w, "Receiver offline", http.StatusServiceUnavailable)
		return
	}
	if _, dup := rm.inFlight[req]; dup {
		s.mu.Unlock()
		http.Error(w, "Duplicate request", http.StatusConflict)
		return
	}
	if kind == "probe" {
		if s.activeProbeUploads >= s.cfg.maxActiveProbes {
			s.mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too many concurrent probes", http.StatusTooManyRequests)
			return
		}
		s.activeProbeUploads++
	} else {
		if s.activeImageUploads >= s.cfg.maxActiveImages || rm.activeImageUploads >= s.cfg.maxRoomImages {
			s.mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Too many concurrent uploads", http.StatusTooManyRequests)
			return
		}
		s.activeImageUploads++
		rm.activeImageUploads++
	}
	s.mu.Unlock()

	releaseUploadSlot := func() {
		s.mu.Lock()
		if kind == "probe" {
			if s.activeProbeUploads > 0 {
				s.activeProbeUploads--
			}
		} else {
			if s.activeImageUploads > 0 {
				s.activeImageUploads--
			}
			if rm.activeImageUploads > 0 {
				rm.activeImageUploads--
			}
		}
		rm.lastActivity = s.cfg.now()
		s.mu.Unlock()
	}
	uploadSlotHeld := true
	defer func() {
		if uploadSlotHeld {
			releaseUploadSlot()
		}
	}()

	// 3. Read body with per-frame size limit and global buffer budget reservation.
	data, reserved, err := s.readBoundedBudget(r.Body, limit, r.ContentLength)
	if err != nil {
		s.releaseBytes(reserved)
		switch {
		case errors.Is(err, errTooLarge):
			http.Error(w, "Payload too large", http.StatusRequestEntityTooLarge)
		case errors.Is(err, errBudgetFull):
			w.Header().Set("Retry-After", "1")
			http.Error(w, "Relay buffer full", http.StatusServiceUnavailable)
		default:
			http.Error(w, "Invalid body", http.StatusBadRequest)
		}
		return
	}
	if len(data) < 32 {
		s.releaseBytes(reserved)
		http.Error(w, "Envelope too short", http.StatusBadRequest)
		return
	}
	// Body read complete; release upload slot before waiting for receiver ack.
	releaseUploadSlot()
	uploadSlotHeld = false

	// Extend both read and write deadlines to cover the full ack wait plus overhead.
	waitDeadline := time.Duration(waitSec)*time.Second + s.cfg.waitWriteMargin
	s.setDeadlines(w, waitDeadline, waitDeadline)

	// 4. Re-check receiver online and duplicate state before enqueueing (no blocking I/O under lock).
	now = s.cfg.now()
	frame := &pendingFrame{
		req:      req,
		kind:     kind,
		data:     data,
		bytes:    reserved,
		enqueued: now,
		ackCh:    make(chan ackResult, 1),
		cancelCh: make(chan struct{}),
	}

	s.mu.Lock()
	rm, err = s.getRoomLocked(room, now, false)
	if err != nil || !s.isRoomOnlineLocked(rm, now) {
		s.releaseFrameSlotLocked(frame)
		s.mu.Unlock()
		http.Error(w, "Receiver offline", http.StatusServiceUnavailable)
		return
	}
	if _, dup := rm.inFlight[req]; dup {
		s.releaseFrameSlotLocked(frame)
		s.mu.Unlock()
		http.Error(w, "Duplicate request", http.StatusConflict)
		return
	}
	if kind == "image" {
		// Latest-wins: cancel any stale queued or in-flight image frame on this relay.
		if rm.imageSlot != nil {
			old := rm.imageSlot
			rm.imageSlot = nil
			old.supersede()
			s.releaseFrameSlotLocked(old)
		}
		for oldReq, oldFrame := range rm.inFlight {
			if oldFrame.kind == "image" {
				delete(rm.inFlight, oldReq)
				oldFrame.supersede()
				s.releaseFrameSlotLocked(oldFrame)
			}
		}
	}
	if rm.ws != nil {
		if kind == "probe" {
			for len(rm.probes) >= maxProbeQueue {
				evicted := rm.probes[0]
				rm.probes = rm.probes[1:]
				evicted.supersede()
				s.releaseFrameSlotLocked(evicted)
			}
			rm.probes = append(rm.probes, frame)
		} else {
			rm.imageSlot = frame
		}
		rm.ws.signal()
	} else if rm.waiter != nil {
		waiter := rm.waiter
		rm.waiter = nil
		rm.inFlight[req] = frame
		frame.writers++
		// Send into the buffered cap-1 channel while holding s.mu so timer/cancel drains never race.
		select {
		case waiter.ch <- frame:
		default:
			frame.writers--
			delete(rm.inFlight, req)
			if kind == "probe" {
				rm.probes = append(rm.probes, frame)
			} else {
				rm.imageSlot = frame
			}
		}
	} else if kind == "probe" {
		for len(rm.probes) >= maxProbeQueue {
			evicted := rm.probes[0]
			rm.probes = rm.probes[1:]
			evicted.supersede()
			s.releaseFrameSlotLocked(evicted)
		}
		rm.probes = append(rm.probes, frame)
	} else {
		rm.imageSlot = frame
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if cur, ok := rm.inFlight[req]; ok && cur == frame {
			delete(rm.inFlight, req)
			if rm.ws != nil {
				rm.ws.signal()
			}
		}
		if rm.imageSlot == frame {
			rm.imageSlot = nil
		}
		for i, p := range rm.probes {
			if p == frame {
				rm.probes = append(rm.probes[:i], rm.probes[i+1:]...)
				break
			}
		}
		s.releaseFrameSlotLocked(frame)
		rm.lastActivity = s.cfg.now()
		s.mu.Unlock()
	}()

	timer := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer timer.Stop()

	select {
	case ack := <-frame.ackCh:
		if ack.errStatus != 0 {
			msg := ack.errMsg
			if msg == "" {
				msg = http.StatusText(ack.errStatus)
			}
			http.Error(w, msg, ack.errStatus)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Length", strconv.Itoa(len(ack.data)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(ack.data)
	case <-frame.cancelCh:
		http.Error(w, "Superseded", http.StatusConflict)
	case <-timer.C:
		http.Error(w, "Receiver timeout", http.StatusGatewayTimeout)
	case <-r.Context().Done():
		frame.supersede()
	}
}

func (s *relayServer) deliverAck(room, req string, data []byte) (roomFound bool, reqFound bool) {
	s.mu.Lock()
	rm, ok := s.rooms[room]
	if !ok {
		s.mu.Unlock()
		return false, false
	}
	f, ok := rm.inFlight[req]
	if ok {
		delete(rm.inFlight, req)
		s.releaseFrameSlotLocked(f)
		rm.lastActivity = s.cfg.now()
		if rm.ws != nil {
			rm.ws.signal()
		}
	}
	s.mu.Unlock()
	if !ok {
		return true, false
	}
	select {
	case f.ackCh <- ackResult{data: data}:
	default:
	}
	return true, true
}

func (s *relayServer) handleAck(w http.ResponseWriter, r *http.Request) {
	if !s.authorize(r) {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	room := r.URL.Query().Get("room")
	req := r.URL.Query().Get("req")
	if !validHexRoom(room) || !validReqID(req) {
		http.Error(w, "Invalid parameters", http.StatusBadRequest)
		return
	}
	if r.ContentLength > defaultMaxAckBytes {
		http.Error(w, "Ack too large", http.StatusRequestEntityTooLarge)
		return
	}
	s.setDeadlines(w, s.cfg.ackReadTimeout, 10*time.Second)
	data, err := readBounded(r.Body, defaultMaxAckBytes)
	if err != nil {
		if errors.Is(err, errTooLarge) {
			http.Error(w, "Ack too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "Invalid ack", http.StatusBadRequest)
		}
		return
	}

	roomFound, reqFound := s.deliverAck(room, req, data)
	if !roomFound {
		http.Error(w, "Unknown request", http.StatusGone)
		return
	}
	if !reqFound {
		http.Error(w, "Request expired", http.StatusGone)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var (
	errTooLarge   = errors.New("payload too large")
	errBudgetFull = errors.New("relay buffer full")
)

func readBounded(rc io.ReadCloser, limit int64) ([]byte, error) {
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errTooLarge
	}
	return data, nil
}

func (s *relayServer) readBoundedBudget(rc io.ReadCloser, limit, contentLength int64) ([]byte, int64, error) {
	defer rc.Close()
	if contentLength > 0 && contentLength <= limit {
		if !s.reserveBytes(contentLength) {
			return nil, 0, errBudgetFull
		}
		buf := make([]byte, contentLength)
		n, err := io.ReadFull(rc, buf)
		if err != nil {
			return nil, contentLength, err
		}
		// Reject unexpected trailing bytes beyond declared Content-Length.
		var extra [1]byte
		if k, _ := rc.Read(extra[:]); k > 0 {
			return nil, contentLength, errTooLarge
		}
		return buf[:n], contentLength, nil
	}
	var out []byte
	var reserved int64
	chunk := make([]byte, 32*1024)
	for {
		n, err := rc.Read(chunk)
		if n > 0 {
			nextLen := int64(len(out)) + int64(n)
			if nextLen > limit {
				return nil, reserved, errTooLarge
			}
			if !s.reserveBytes(int64(n)) {
				return nil, reserved, errBudgetFull
			}
			reserved += int64(n)
			out = append(out, chunk[:n]...)
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, reserved, err
		}
	}
	return out, reserved, nil
}

func parseSANList(raw string) ([]net.IP, []string, error) {
	var ips []net.IP
	var dns []string
	seen := make(map[string]struct{})
	for _, item := range strings.Split(raw, ",") {
		h := strings.TrimSpace(item)
		if h == "" {
			continue
		}
		if strings.ContainsAny(h, " \t\r\n/") {
			return nil, nil, fmt.Errorf("invalid SAN entry %q", h)
		}
		if _, dup := seen[strings.ToLower(h)]; dup {
			continue
		}
		seen[strings.ToLower(h)] = struct{}{}
		if ip := net.ParseIP(h); ip != nil {
			ips = append(ips, ip)
		} else {
			dns = append(dns, h)
		}
	}
	if len(ips) == 0 && len(dns) == 0 {
		return nil, nil, errors.New("at least one valid SAN entry is required")
	}
	return ips, dns, nil
}

func makeSelfSigned(hosts []string) (tls.Certificate, string, error) {
	ips, dns, err := parseSANList(strings.Join(hosts, ","))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "SnapRelay Relay"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour * 5),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  ips,
		DNSNames:     dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}, hex.EncodeToString(sum[:]), nil
}

func main() {
	listen := flag.String("listen", "127.0.0.1:18770", "listen address host:port")
	auth := flag.String("auth", os.Getenv("SNAPRELAY_RELAY_AUTH"), "shared X-Relay-Auth secret (min 16 chars; prefer -auth-file)")
	authFile := flag.String("auth-file", os.Getenv("SNAPRELAY_RELAY_AUTH_FILE"), "path to restricted file (0600/0640) containing auth secret")
	allowUnauthLoopback := flag.Bool("allow-unauthenticated-loopback", false, "explicit dev exception: allow empty auth ONLY on literal loopback IP")
	trustedProxies := flag.String("trusted-proxies", os.Getenv("SNAPRELAY_TRUSTED_PROXIES"), "comma-separated trusted reverse-proxy IPs/CIDRs for X-Forwarded-For (empty = ignore)")
	maxBytes := flag.Int64("max-bytes", defaultMaxBytes, "max encrypted image payload size in bytes")
	maxGlobalBytes := flag.Int64("max-global-bytes", defaultMaxGlobalBytes, "max global in-memory payload budget in bytes")
	maxRooms := flag.Int("max-rooms", defaultMaxRooms, "max concurrent rooms")
	maxActiveImages := flag.Int("max-active-uploads", defaultMaxActiveImages, "max concurrent image uploads")
	maxWSConns := flag.Int("max-ws-conns", defaultMaxWSConns, "max concurrent WebSocket receiver connections")
	certPath := flag.String("cert", "", "TLS certificate PEM path")
	keyPath := flag.String("key", "", "TLS private key PEM path")
	selfSigned := flag.Bool("self-signed", false, "generate an ephemeral self-signed TLS cert and print its SHA-256 pin")
	san := flag.String("san", "127.0.0.1", "comma-separated host/IP SANs for -self-signed")
	flag.Parse()

	secret, err := resolveAndValidateOptions(serverCLIOptions{
		listen:              *listen,
		auth:                *auth,
		authFile:            *authFile,
		allowUnauthLoopback: *allowUnauthLoopback,
		trustedProxies:      *trustedProxies,
		certPath:            *certPath,
		keyPath:             *keyPath,
		selfSigned:          *selfSigned,
		san:                 *san,
	})
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}
	proxies, err := parseTrustedProxies(*trustedProxies)
	if err != nil {
		log.Fatalf("configuration error: %v", err)
	}

	srv := newRelayServer(relayConfig{
		auth:                 secret,
		allowUnauthenticated: secret == "" && *allowUnauthLoopback,
		trustedProxies:       proxies,
		maxBytes:             *maxBytes,
		maxGlobalBytes:       *maxGlobalBytes,
		maxRooms:             *maxRooms,
		maxActiveImages:      *maxActiveImages,
		maxWSConns:           *maxWSConns,
	})
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           srv.handler(),
		ReadHeaderTimeout: srv.cfg.readHeaderTimeout,
		WriteTimeout:      time.Duration(srv.cfg.maxPushWaitSec)*time.Second + srv.cfg.uploadReadTimeout + srv.cfg.waitWriteMargin,
		IdleTimeout:       srv.cfg.idleTimeout,
		MaxHeaderBytes:    16 * 1024,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.closeAllWS(shutdownCtx)
		_ = httpSrv.Shutdown(shutdownCtx)
	}()

	if *certPath != "" && *keyPath != "" {
		log.Printf("snaprelay-relay listening with TLS on %s (auth=%v)", *listen, srv.cfg.auth != "")
		if err := httpSrv.ListenAndServeTLS(*certPath, *keyPath); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
		return
	}
	if *selfSigned {
		cert, pin, err := makeSelfSigned(strings.Split(*san, ","))
		if err != nil {
			log.Fatalf("self-signed cert error: %v", err)
		}
		httpSrv.TLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		fmt.Printf("SNAPRELAY_RELAY_PIN=%s\n", pin)
		log.Printf("snaprelay-relay listening with ephemeral TLS on %s (auth=%v)", *listen, srv.cfg.auth != "")
		ln, err := tls.Listen("tcp", *listen, httpSrv.TLSConfig)
		if err != nil {
			log.Fatalf("listen error: %v", err)
		}
		if err := httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("server error: %v", err)
		}
		return
	}
	log.Printf("snaprelay-relay listening with HTTP on %s (auth=%v; terminate TLS at reverse proxy)", *listen, srv.cfg.auth != "")
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("server error: %v", err)
	}
}
