package relay

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/conn-castle/agent-access/protocol"
)

// WSConnectRequest carries the authenticated upgrade metadata forwarded from
// API Gateway $connect (or LocalGateway) into Server.HandleWSConnect.
type WSConnectRequest struct {
	ConnID       string
	Query        url.Values
	AuthHeader   string
	OriginHeader string
}

// WSHandler receives WebSocket lifecycle events from either API Gateway or LocalGateway.
type WSHandler interface {
	HandleWSConnect(ctx context.Context, req WSConnectRequest) int
	HandleWSMessage(ctx context.Context, connID string, payload []byte) int
	HandleWSDisconnect(ctx context.Context, connID string)
}

type localWSConn struct {
	id      string
	ws      *websocket.Conn
	writeMu sync.Mutex
	closed  bool
}

// LocalGateway implements SocketGateway over real coder/websocket connections
// while faithfully enforcing AWS API Gateway WebSocket constraints:
//   - Text frames only (binary frames rejected with 1003 Unsupported Data)
//   - Hard 32 KiB single-frame cap (oversize frames rejected with 1009 Message Too Big)
//   - PostToConnection returns ErrConnectionGone (410) during $connect before 101 completes
//   - Fault-injection hooks for out-of-order delivery, duplicates, 410 Gone,
//     dropped $disconnect, and non-protocol JSON error frames.
type LocalGateway struct {
	handler WSHandler

	mu              sync.Mutex
	conns           map[string]*localWSConn
	connecting      map[string]struct{}
	forceGone       map[string]bool
	dropDisconnect  map[string]bool
	postInterceptor func(connID string, payload []byte, next func([]byte) error) error
	wg              sync.WaitGroup
}

var _ SocketGateway = (*LocalGateway)(nil)

// NewLocalGateway creates a LocalGateway bound to handler.
func NewLocalGateway(handler WSHandler) *LocalGateway {
	return &LocalGateway{
		handler:        handler,
		conns:          make(map[string]*localWSConn),
		connecting:     make(map[string]struct{}),
		forceGone:      make(map[string]bool),
		dropDisconnect: make(map[string]bool),
	}
}

// SetHandler updates the WSHandler target (used when constructing Server and LocalGateway together).
func (g *LocalGateway) SetHandler(h WSHandler) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.handler = h
}

// SetPostInterceptor installs a test hook wrapping every PostToConnection send
// (e.g., to inject out-of-order or duplicate frame delivery).
func (g *LocalGateway) SetPostInterceptor(fn func(connID string, payload []byte, next func([]byte) error) error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.postInterceptor = fn
}

// SetForceGone causes PostToConnection to return ErrConnectionGone for connID.
func (g *LocalGateway) SetForceGone(connID string, gone bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if gone {
		g.forceGone[connID] = true
	} else {
		delete(g.forceGone, connID)
	}
}

// SetDropDisconnect suppresses HandleWSDisconnect when connID closes (simulating
// a missed API Gateway $disconnect delivery).
func (g *LocalGateway) SetDropDisconnect(connID string, drop bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if drop {
		g.dropDisconnect[connID] = true
	} else {
		delete(g.dropDisconnect, connID)
	}
}

// InjectRawText writes an arbitrary UTF-8 text frame directly to connID
// (e.g., to simulate API Gateway non-protocol JSON error frames).
func (g *LocalGateway) InjectRawText(ctx context.Context, connID, text string) error {
	return g.writeRawText(ctx, connID, []byte(text))
}

// ActiveConnIDs returns the currently registered connection IDs (useful in tests).
func (g *LocalGateway) ActiveConnIDs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	ids := make([]string, 0, len(g.conns))
	for id := range g.conns {
		ids = append(ids, id)
	}
	return ids
}

func (g *LocalGateway) writeRawText(ctx context.Context, connID string, payload []byte) error {
	if len(payload) > protocol.MaxWebSocketFrameBytes {
		return fmt.Errorf("websocket frame exceeds %d bytes (%d bytes)", protocol.MaxWebSocketFrameBytes, len(payload))
	}

	g.mu.Lock()
	if _, inConnect := g.connecting[connID]; inConnect {
		g.mu.Unlock()
		return ErrConnectionGone
	}
	if g.forceGone[connID] {
		g.mu.Unlock()
		return ErrConnectionGone
	}
	c := g.conns[connID]
	g.mu.Unlock()
	if c == nil {
		return ErrConnectionGone
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return ErrConnectionGone
	}
	writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := c.ws.Write(writeCtx, websocket.MessageText, payload); err != nil {
		return ErrConnectionGone
	}
	return nil
}

func (g *LocalGateway) PostToConnection(ctx context.Context, connID string, payload []byte) error {
	g.mu.Lock()
	interceptor := g.postInterceptor
	g.mu.Unlock()

	send := func(p []byte) error {
		return g.writeRawText(ctx, connID, p)
	}
	if interceptor != nil {
		return interceptor(connID, payload, send)
	}
	return send(payload)
}

func (g *LocalGateway) DeleteConnection(_ context.Context, connID string) error {
	g.mu.Lock()
	c := g.conns[connID]
	delete(g.conns, connID)
	g.mu.Unlock()
	if c == nil {
		return nil
	}
	c.writeMu.Lock()
	c.closed = true
	c.writeMu.Unlock()
	// Close asynchronously so an unread peer cannot block DeleteConnection for
	// coder/websocket's 5s RFC 6455 close handshake timeout.
	go func() {
		_ = c.ws.Close(websocket.StatusNormalClosure, "")
	}()
	return nil
}

// CloseAll forcibly closes every active local WebSocket connection on shutdown.
func (g *LocalGateway) CloseAll(code websocket.StatusCode, reason string) {
	g.mu.Lock()
	snapshot := make([]*localWSConn, 0, len(g.conns))
	for id, c := range g.conns {
		snapshot = append(snapshot, c)
		delete(g.conns, id)
	}
	g.mu.Unlock()

	for _, c := range snapshot {
		c.writeMu.Lock()
		c.closed = true
		c.writeMu.Unlock()
		go func(lc *localWSConn) {
			_ = lc.ws.Close(code, reason)
		}(c)
	}
}

// ServeWS handles HTTP upgrade requests on the local WebSocket endpoint (GET /{$}).
func (g *LocalGateway) ServeWS(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	h := g.handler
	g.mu.Unlock()
	if h == nil {
		http.Error(w, "websocket handler unavailable", http.StatusServiceUnavailable)
		return
	}

	connID, err := randomID("ws")
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	// Mark connID as inside $connect so any PostToConnection attempt fails with 410 Gone,
	// matching AWS API Gateway WebSocket semantics.
	g.mu.Lock()
	g.connecting[connID] = struct{}{}
	g.mu.Unlock()

	status := h.HandleWSConnect(r.Context(), WSConnectRequest{
		ConnID:       connID,
		Query:        r.URL.Query(),
		AuthHeader:   r.Header.Get("Authorization"),
		OriginHeader: r.Header.Get("Origin"),
	})
	if status != http.StatusOK {
		g.mu.Lock()
		delete(g.connecting, connID)
		g.mu.Unlock()
		w.WriteHeader(status)
		return
	}

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
	})
	if err != nil {
		g.mu.Lock()
		delete(g.connecting, connID)
		g.mu.Unlock()
		h.HandleWSDisconnect(context.Background(), connID)
		return
	}
	ws.SetReadLimit(protocol.MaxWebSocketFrameBytes)

	lc := &localWSConn{id: connID, ws: ws}
	g.mu.Lock()
	delete(g.connecting, connID)
	g.conns[connID] = lc
	g.mu.Unlock()

	g.wg.Add(1)
	defer g.wg.Done()
	defer func() {
		g.mu.Lock()
		delete(g.conns, connID)
		drop := g.dropDisconnect[connID]
		delete(g.dropDisconnect, connID)
		delete(g.forceGone, connID)
		g.mu.Unlock()

		lc.writeMu.Lock()
		lc.closed = true
		_ = ws.CloseNow()
		lc.writeMu.Unlock()

		if !drop {
			h.HandleWSDisconnect(context.Background(), connID)
		}
	}()

	for {
		msgType, data, err := ws.Read(r.Context())
		if err != nil {
			var closeErr websocket.CloseError
			if errors.As(err, &closeErr) {
				return
			}
			return
		}
		if msgType != websocket.MessageText {
			lc.writeMu.Lock()
			lc.closed = true
			_ = ws.Close(websocket.StatusUnsupportedData, "binary frames not supported")
			lc.writeMu.Unlock()
			return
		}
		h.HandleWSMessage(r.Context(), connID, data)
	}
}
