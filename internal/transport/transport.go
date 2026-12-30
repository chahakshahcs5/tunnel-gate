// Package transport provides the shared WebSocket-to-net.Conn adapter, yamux
// settings, stream framing, and bidirectional byte bridging used by both
// tunnel-gate (server) and tunnel-client (client).
package transport

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

type HTTPRoute struct {
	Domains []string `json:"domains"`
	Target  string   `json:"target"`
}

type PortRoute struct {
	PublicPort int    `json:"publicPort"`
	BindIP     string `json:"bindIP,omitempty"`
	Target     string `json:"target"`
}

// TLSRoute exposes a hostname + ALPN protocol over shared port 443 without
// consuming a raw TCP port. Mode is "terminate" (gateway terminates TLS using
// Caddy's certificate and forwards plaintext TCP) or "passthrough" (raw TLS
// bytes forwarded untouched to the client target).
type TLSRoute struct {
	Domains []string `json:"domains"`
	ALPN    string   `json:"alpn"`
	Mode    string   `json:"mode,omitempty"`
	Target  string   `json:"target"`
}

type ClientHello struct {
	HTTP []HTTPRoute `json:"http,omitempty"`
	TCP  []PortRoute `json:"tcp,omitempty"`
	UDP  []PortRoute `json:"udp,omitempty"`
	TLS  []TLSRoute  `json:"tls,omitempty"`
}

type ServerAck struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

type StreamHeader struct {
	Kind   string `json:"kind"` // "http", "tcp", "udp", "tls"
	Host   string `json:"host,omitempty"`
	Port   int    `json:"port,omitempty"`
	BindIP string `json:"bindIP,omitempty"`
	ALPN   string `json:"alpn,omitempty"`
}

func YamuxConfig() *yamux.Config {
	c := yamux.DefaultConfig()
	c.LogOutput = io.Discard
	c.EnableKeepAlive = true
	c.KeepAliveInterval = 15 * time.Second
	c.ConnectionWriteTimeout = 20 * time.Second
	c.MaxStreamWindowSize = 1024 * 1024
	c.StreamOpenTimeout = 30 * time.Second
	c.StreamCloseTimeout = 30 * time.Second
	return c
}

// WSConn adapts a WebSocket into a net.Conn so yamux can run on top of it.
type WSConn struct {
	ws *websocket.Conn

	readMu    sync.Mutex
	buf       []byte
	readBy    atomic.Int64
	writeBy   atomic.Int64
	closeOnce sync.Once
}

func NewWSConn(ws *websocket.Conn) *WSConn {
	return &WSConn{ws: ws}
}

func (c *WSConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(c.buf) == 0 {
		ctx, cancel := c.deadlineContext(true)
		typ, data, err := c.ws.Read(ctx)
		cancel()
		if err != nil {
			return 0, err
		}
		if typ != websocket.MessageBinary {
			continue
		}
		c.buf = data
	}
	n := copy(p, c.buf)
	c.buf = c.buf[n:]
	return n, nil
}

func (c *WSConn) Write(p []byte) (int, error) {
	ctx, cancel := c.deadlineContext(false)
	defer cancel()
	if err := c.ws.Write(ctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *WSConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		err = c.ws.Close(websocket.StatusNormalClosure, "closed")
	})
	return err
}

func (c *WSConn) LocalAddr() net.Addr  { return wsAddr("client") }
func (c *WSConn) RemoteAddr() net.Addr { return wsAddr("server") }

func (c *WSConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *WSConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.readBy.Store(0)
	} else {
		c.readBy.Store(t.UnixNano())
	}
	return nil
}

func (c *WSConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.writeBy.Store(0)
	} else {
		c.writeBy.Store(t.UnixNano())
	}
	return nil
}

func (c *WSConn) deadlineContext(read bool) (context.Context, context.CancelFunc) {
	var v int64
	if read {
		v = c.readBy.Load()
	} else {
		v = c.writeBy.Load()
	}
	if v == 0 {
		return context.WithCancel(context.Background())
	}
	return context.WithDeadline(context.Background(), time.Unix(0, v))
}

type wsAddr string

func (a wsAddr) Network() string { return "ws" }
func (a wsAddr) String() string  { return string(a) }

func Bridge(a, b io.ReadWriteCloser) {
	BridgeCount(a, b, nil, nil)
}

// BridgeCount copies bytes bidirectionally until either side closes, adding
// transferred byte counts to aToB (read from b, written to a) and bToA (read
// from a, written to b) when non-nil.
func BridgeCount(a, b io.ReadWriteCloser, aToB, bToA *atomic.Int64) {
	done := make(chan struct{}, 2)
	go func() {
		n, _ := io.Copy(a, b)
		if aToB != nil && n > 0 {
			aToB.Add(n)
		}
		done <- struct{}{}
	}()
	go func() {
		n, _ := io.Copy(b, a)
		if bToA != nil && n > 0 {
			bToA.Add(n)
		}
		done <- struct{}{}
	}()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

func WriteFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > 1<<20 {
		return errors.New("frame too large")
	}
	var lb [4]byte
	binary.BigEndian.PutUint32(lb[:], uint32(len(b)))
	if _, err := w.Write(lb[:]); err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func ReadFrame(r io.Reader, v any) error {
	var lb [4]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(lb[:])
	if n == 0 || n > 1<<20 {
		return fmt.Errorf("invalid frame length %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func WritePacket(w io.Writer, p []byte) error {
	if len(p) > 65535 {
		return errors.New("udp packet too large")
	}
	var lb [2]byte
	binary.BigEndian.PutUint16(lb[:], uint16(len(p)))
	if _, err := w.Write(lb[:]); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}

func ReadPacket(r io.Reader, dst []byte) (int, error) {
	var lb [2]byte
	if _, err := io.ReadFull(r, lb[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(lb[:]))
	if n > len(dst) {
		return 0, errors.New("udp buffer too small")
	}
	_, err := io.ReadFull(r, dst[:n])
	return n, err
}
