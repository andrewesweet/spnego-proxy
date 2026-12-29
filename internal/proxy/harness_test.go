package proxy

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type RecordedRequest struct {
	*http.Request
	BodyBytes []byte
}

type MockUpstreamProxy struct {
	listener     net.Listener
	responseFunc func(*http.Request) *http.Response

	mu       sync.Mutex
	requests []*RecordedRequest

	wg     sync.WaitGroup
	closed chan struct{}
}

func NewMockUpstreamProxy(t *testing.T, responseFunc func(*http.Request) *http.Response) *MockUpstreamProxy {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MockUpstreamProxy: listen: %v", err)
	}
	if responseFunc == nil {
		responseFunc = defaultMockResponse
	}
	m := &MockUpstreamProxy{
		listener:     l,
		responseFunc: responseFunc,
		closed:       make(chan struct{}),
	}
	m.wg.Go(m.acceptLoop)
	return m
}

func defaultMockResponse(_ *http.Request) *http.Response {
	return &http.Response{
		StatusCode:    http.StatusOK,
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		Body:          http.NoBody,
		ContentLength: 0,
	}
}

func (m *MockUpstreamProxy) acceptLoop() {
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			select {
			case <-m.closed:
				return
			default:
			}
			continue
		}
		m.wg.Go(func() { m.handleConn(conn) })
	}
}

func (m *MockUpstreamProxy) handleConn(conn net.Conn) {
	defer func() { _ = conn.Close() }()

	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		return
	}

	var bodyBytes []byte
	if req.Body != nil {
		bodyBytes, _ = io.ReadAll(req.Body)
		_ = req.Body.Close()
	}

	m.mu.Lock()
	m.requests = append(m.requests, &RecordedRequest{
		Request:   req,
		BodyBytes: bodyBytes,
	})
	m.mu.Unlock()

	resp := m.responseFunc(req)
	if resp == nil {
		return
	}
	if resp.Body != nil {
		defer func() { _ = resp.Body.Close() }()
	}
	_ = resp.Write(conn)
}

func (m *MockUpstreamProxy) Addr() string {
	return m.listener.Addr().String()
}

func (m *MockUpstreamProxy) Requests() []*RecordedRequest {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*RecordedRequest, len(m.requests))
	copy(out, m.requests)
	return out
}

func (m *MockUpstreamProxy) Close() {
	close(m.closed)
	_ = m.listener.Close()
	m.wg.Wait()
}

type ProxyUnderTest struct {
	listener net.Listener

	Provider *stubTokenProvider

	mu  sync.RWMutex
	cfg Config

	wg     sync.WaitGroup
	closed chan struct{}
}

func (p *ProxyUnderTest) getConfig() Config {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.cfg
}

func (p *ProxyUnderTest) SetConnectPorts(ports []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg.ConnectPorts = ports
}

func (p *ProxyUnderTest) SetForwardingConfig(fwd ForwardingConfig) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg.Forwarding = fwd
}

func (p *ProxyUnderTest) SetIdleTimeout(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg.IdleTimeout = d
}

func (p *ProxyUnderTest) SetAllowedIPs(ips []*net.IPNet) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg.AllowedIPs = ips
}

func (p *ProxyUnderTest) SetNoProxy(m *NoProxyMatcher) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.cfg.NoProxy = m
}

func (p *ProxyUnderTest) SetUpstreamTLS(cfg UpstreamTLSConfig) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cfg.Dialer == nil {
		cfg.Dialer = p.cfg.UpstreamTLS.Dialer
	}
	if err := cfg.BuildTLSConfig(); err != nil {
		panic("SetUpstreamTLS: " + err.Error())
	}
	p.cfg.UpstreamTLS = cfg
}

func NewProxyUnderTest(t *testing.T, upstream string) *ProxyUnderTest {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ProxyUnderTest: listen: %v", err)
	}
	const dialTimeout = 5 * time.Second
	provider := &stubTokenProvider{token: "test-token"}
	p := &ProxyUnderTest{
		listener: l,
		Provider: provider,
		cfg: Config{
			Upstream:    upstream,
			Provider:    provider,
			Pseudonym:   testPseudonym,
			DialTimeout: dialTimeout,
			ReadTimeout: 5 * time.Second,
			KeepAlive:   0,
			UpstreamTLS: UpstreamTLSConfig{
				Dialer: &net.Dialer{Timeout: dialTimeout},
			},
		},
		closed: make(chan struct{}),
	}
	p.wg.Go(p.acceptLoop)
	return p
}

func (p *ProxyUnderTest) acceptLoop() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			select {
			case <-p.closed:
				return
			default:
			}
			continue
		}
		p.wg.Go(func() {
			handleClient(conn, p.getConfig())
		})
	}
}

func (p *ProxyUnderTest) Addr() string {
	return p.listener.Addr().String()
}

func (p *ProxyUnderTest) Close() {
	close(p.closed)
	_ = p.listener.Close()
	p.wg.Wait()
}

func assertHeaderPresent(t *testing.T, header http.Header, key, expectedValue string) {
	t.Helper()
	if got := header.Get(key); got != expectedValue {
		t.Errorf("header %q: want %q, got %q", key, expectedValue, got)
	}
}

func assertHeaderAbsent(t *testing.T, header http.Header, key string) {
	t.Helper()
	if vals, ok := header[http.CanonicalHeaderKey(key)]; ok {
		t.Errorf("header %q: want absent, got %q", key, vals)
	}
}

func assertStatusCode(t *testing.T, resp *http.Response, expected int) {
	t.Helper()
	if resp.StatusCode != expected {
		t.Errorf("status code: want %d, got %d", expected, resp.StatusCode)
	}
}

func proxyRoundTrip(t *testing.T, headers http.Header, setup ...func(*ProxyUnderTest)) *RecordedRequest {
	t.Helper()
	upstream := NewMockUpstreamProxy(t, nil)
	t.Cleanup(upstream.Close)

	proxy := NewProxyUnderTest(t, upstream.Addr())
	for _, fn := range setup {
		fn(proxy)
	}
	t.Cleanup(proxy.Close)

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req, _ := http.NewRequest("GET", "http://example.com/test", nil)
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	_ = resp.Body.Close()
	assertStatusCode(t, resp, http.StatusOK)

	reqs := upstream.Requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}
	return reqs[0]
}

func proxyRawRoundTrip(t *testing.T, rawReq string, setup ...func(*ProxyUnderTest)) (*http.Response, []*RecordedRequest) {
	t.Helper()
	return proxyRawRoundTripWithUpstream(t, rawReq, nil, setup...)
}

func proxyRawRoundTripWithUpstream(t *testing.T, rawReq string, respFunc func(*http.Request) *http.Response, setup ...func(*ProxyUnderTest)) (*http.Response, []*RecordedRequest) {
	t.Helper()
	upstream := NewMockUpstreamProxy(t, respFunc)
	t.Cleanup(upstream.Close)
	proxy := NewProxyUnderTest(t, upstream.Addr())
	for _, fn := range setup {
		fn(proxy)
	}
	t.Cleanup(proxy.Close)
	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.Write([]byte(rawReq)); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp, upstream.Requests()
}

// MockUpstreamProxy writes through http.Response.Write, which sanitises the malformed framing.
func rawCannedUpstreamRoundTrip(t *testing.T, urlPath, cannedResp string) *http.Response {
	t.Helper()

	rawUpstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = rawUpstream.Close() })

	var wg sync.WaitGroup
	wg.Go(func() {
		conn, aerr := rawUpstream.Accept()
		if aerr != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(conn))
		_, _ = conn.Write([]byte(cannedResp))
	})
	t.Cleanup(wg.Wait)

	proxy := NewProxyUnderTest(t, rawUpstream.Addr().String())
	t.Cleanup(proxy.Close)

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	req, _ := http.NewRequest("GET", "http://example.com"+urlPath, nil)
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func waitForDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleClient did not return within 5s")
	}
}

func defaultTestConfig(upstream string, provider TokenProvider) Config {
	const dialTimeout = 5 * time.Second
	return Config{
		Upstream:    upstream,
		Provider:    provider,
		Pseudonym:   testPseudonym,
		DialTimeout: dialTimeout,
		ReadTimeout: 5 * time.Second,
		UpstreamTLS: UpstreamTLSConfig{
			Dialer: &net.Dialer{Timeout: dialTimeout},
		},
	}
}

func TestComplianceHarnessSmokeTest(t *testing.T) {
	const upstreamBody = "hello from upstream"

	upstream := NewMockUpstreamProxy(t, func(_ *http.Request) *http.Response {
		body := upstreamBody
		return &http.Response{
			StatusCode:    http.StatusOK,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"X-Upstream": {"true"}},
			Body:          io.NopCloser(strings.NewReader(body)),
			ContentLength: int64(len(body)),
		}
	})
	defer upstream.Close()

	proxy := NewProxyUnderTest(t, upstream.Addr())
	defer proxy.Close()

	conn, err := net.DialTimeout("tcp", proxy.Addr(), 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	req, _ := http.NewRequest("GET", "http://example.com/test", nil)
	req.Header.Set("X-Custom", "value")
	if err := req.WriteProxy(conn); err != nil {
		t.Fatalf("write request: %v", err)
	}

	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	assertStatusCode(t, resp, http.StatusOK)
	assertHeaderPresent(t, resp.Header, "X-Upstream", "true")

	if via := resp.Header.Get(headerVia); via == "" {
		t.Error("expected Via header in response, got empty")
	} else if !strings.Contains(via, testPseudonym) {
		t.Errorf("Via header %q does not contain pseudonym %q", via, testPseudonym)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != upstreamBody {
		t.Errorf("body: want %q, got %q", upstreamBody, string(body))
	}

	reqs := upstream.Requests()
	if len(reqs) != 1 {
		t.Fatalf("upstream received %d requests, want 1", len(reqs))
	}
	upstreamReq := reqs[0]

	assertHeaderPresent(t, upstreamReq.Header, headerProxyAuthorization, "Negotiate test-token")

	assertHeaderPresent(t, upstreamReq.Header, "X-Custom", "value")

	if via := upstreamReq.Header.Get(headerVia); via == "" {
		t.Error("expected Via header in upstream request, got empty")
	}

	assertHeaderAbsent(t, upstreamReq.Header, "X-Nonexistent")
}

const testPseudonym = "spnego-proxy-test"

type stubTokenProvider struct {
	calls  atomic.Int64
	err    error
	token  string
	delay  time.Duration
	closed atomic.Bool

	inFlight    atomic.Int64
	maxInFlight atomic.Int64
}

func (s *stubTokenProvider) GetToken() (string, error) {
	s.calls.Add(1)
	current := s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	for {
		maxInFlight := s.maxInFlight.Load()
		if current <= maxInFlight || s.maxInFlight.CompareAndSwap(maxInFlight, current) {
			break
		}
	}
	if s.delay > 0 {
		time.Sleep(s.delay)
	}
	if s.err != nil {
		return "", s.err
	}
	return s.token, nil
}

func (s *stubTokenProvider) readyGrant() (tokenGrant, bool) {
	if s.err != nil || s.delay > 0 {
		return tokenGrant{}, false
	}
	token, err := s.GetToken()
	return tokenGrant{token: token}, err == nil
}

func (s *stubTokenProvider) Close() error {
	s.closed.Store(true)
	return nil
}
