package proxy

import (
	"context"
	"net"
	"sync"
	"time"
)

// ClientSession holds the per-connection state for one accepted client connection.
type ClientSession struct {
	stopForce   func() bool
	ctx         context.Context
	conn        net.Conn
	cfg         Config
	clientAddr  string
	accepted    time.Time
	retryClient bool
	interim     bool
	fast        bool
	first       int
	plain       int
	loopAfter   int

	mu   sync.Mutex
	idle bool

	reqReader *headReader

	grant          tokenGrant
	proxyConn      *responseConn
	upstreamReader *headReader

	tunnel *tunnel
}
