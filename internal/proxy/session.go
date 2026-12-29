package proxy

import (
	"context"
	"net"
	"sync"
)

// ClientSession holds the per-connection state for one accepted client connection.
type ClientSession struct {
	stopForce   func() bool
	ctx         context.Context
	conn        net.Conn
	cfg         Config
	clientAddr  string
	retryClient bool
	interim     bool
	fast        bool

	mu   sync.Mutex
	idle bool

	reqReader *headReader

	grant          tokenGrant
	proxyConn      *responseConn
	upstreamReader *headReader

	tunnel *tunnel
}
