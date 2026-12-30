package proxy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// goroutineClients counts the clients that goroutines serve, and not an event loop.
var goroutineClients atomic.Int64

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
	room *sendRoom // of the answer that is going out

	reqReader *headReader

	grant     tokenGrant
	proxyConn *responseConn

	tunnel *tunnel
}
