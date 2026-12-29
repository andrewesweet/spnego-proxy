package proxy

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// goroutineClients counts the clients that goroutines serve at the moment, and
// not an event loop.
var goroutineClients atomic.Int64

// ClientSession holds the per-connection state for one accepted client
// connection. Exactly one ClientSession is constructed per handleClientCtx
// invocation and lives for the duration of that connection.
//
// It replaces the previous convention of threading the
// (conn, cfg, clientAddr) tuple — plus the lazily-dialled upstream
// connection and its reader — through every per-connection handler as bare
// parameters. The per-request *http.Request is NOT session state: it varies
// every keep-alive iteration and stays a method parameter.
//
// Ownership rules (enforced by structure, previously by convention):
//   - conn is owned by serveClient, which finishes and closes it (issue #75),
//     until a tunnel takes it over.
//   - reqReader is created exactly once over conn and reused on every
//     keep-alive iteration; recreating it would drop buffered bytes for
//     pipelined requests.
//   - proxyConn / upstreamReader are lazily dialled on the first
//     via-upstream plain-HTTP request and reused on subsequent ones
//     (RFC 4559 §5); they are closed by the serveClient defer. The
//     CONNECT-via-upstream and noproxy-direct flows use their own
//     method-local connections and never touch these fields.
//   - cfg is a read-only value snapshot, identical to the previous
//     pass-by-value Config parameter.
type ClientSession struct {
	stopForce   func() bool // hand forced shutdown to the tunnel on commit
	ctx         context.Context
	conn        net.Conn
	cfg         Config
	clientAddr  string
	accepted    time.Time // when the wait for the first request began, if that was earlier
	retryClient bool      // a local error left the next request boundary intact
	interim     bool      // an interim response reached this client
	fast        bool      // see fastPathAllowed
	first       int       // the number of the first request that run reads
	plain       int       // requests in a row that relayFast has served
	loopAfter   int       // so many of them let an event loop go on, see joinsLoop

	mu   sync.Mutex
	idle bool

	reqReader *headReader

	grant          tokenGrant
	proxyConn      *responseConn
	upstreamReader *headReader

	// tunnel is set when a CONNECT opened one. It ends the session and owns conn.
	// It is also set when an event loop goes on with the requests.
	tunnel *tunnel
}
