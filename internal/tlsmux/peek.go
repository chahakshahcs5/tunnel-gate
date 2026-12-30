// Package tlsmux inspects the opening TLS ClientHello of a TCP connection
// without decrypting it, extracting SNI (server_name) and ALPN protocol names so
// a single port 443 listener can demultiplex HTTP/HTTPS, Postgres 17 direct TLS,
// Redis TLS, and tunnel-client-wrapped TCP streams by hostname.
package tlsmux

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	DefaultMaxHelloBytes = 16 * 1024
	DefaultPeekTimeout   = 3 * time.Second

	tlsRecordTypeHandshake = 0x16
	tlsHandshakeHello      = 0x01
	extServerName          = 0x0000
	extALPN                = 0x0010
)

var (
	ErrHelloTooLarge = errors.New("tls ClientHello exceeds max buffer")
	ErrBadHello      = errors.New("malformed tls ClientHello")
)

// ClientHelloInfo holds routing metadata extracted from a TLS ClientHello.
type ClientHelloInfo struct {
	ServerName string
	ALPN       []string
}

// HasALPN reports whether proto appears in the advertised ALPN list.
func (c ClientHelloInfo) HasALPN(proto string) bool {
	want := strings.ToLower(strings.TrimSpace(proto))
	for _, p := range c.ALPN {
		if strings.ToLower(p) == want {
			return true
		}
	}
	return false
}

// PeekClientHello reads just enough bytes from conn to parse a TLS ClientHello
// (supporting fragmented handshake records). All bytes read are returned in
// peeked so the caller can replay them via NewReplayConn.
func PeekClientHello(conn net.Conn, maxBytes int, timeout time.Duration) (info ClientHelloInfo, peeked []byte, isTLS bool, err error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxHelloBytes
	}
	if timeout <= 0 {
		timeout = DefaultPeekTimeout
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var handshake []byte
	var expectedLen = -1
	hdr := make([]byte, 5)

	for {
		n, rerr := io.ReadFull(conn, hdr)
		if n > 0 {
			peeked = append(peeked, hdr[:n]...)
		}
		if rerr != nil {
			if len(handshake) > 0 {
				return info, peeked, true, rerr
			}
			return info, peeked, false, rerr
		}
		// Not a TLS handshake record (content type 22, major version 3).
		if len(handshake) == 0 && (hdr[0] != tlsRecordTypeHandshake || hdr[1] != 0x03) {
			return info, peeked, false, nil
		}
		if hdr[0] != tlsRecordTypeHandshake || hdr[1] != 0x03 {
			return info, peeked, true, ErrBadHello
		}
		recLen := int(binary.BigEndian.Uint16(hdr[3:5]))
		if recLen <= 0 || len(peeked)+recLen > maxBytes {
			return info, peeked, true, ErrHelloTooLarge
		}
		frag := make([]byte, recLen)
		m, ferr := io.ReadFull(conn, frag)
		if m > 0 {
			peeked = append(peeked, frag[:m]...)
			handshake = append(handshake, frag[:m]...)
		}
		if ferr != nil {
			return info, peeked, true, ferr
		}
		if expectedLen < 0 && len(handshake) >= 4 {
			if handshake[0] != tlsHandshakeHello {
				return info, peeked, true, ErrBadHello
			}
			expectedLen = 4 + (int(handshake[1])<<16 | int(handshake[2])<<8 | int(handshake[3]))
			if expectedLen > maxBytes {
				return info, peeked, true, ErrHelloTooLarge
			}
		}
		if expectedLen > 0 && len(handshake) >= expectedLen {
			parsed, perr := ParseClientHello(handshake[:expectedLen])
			return parsed, peeked, true, perr
		}
	}
}

// ParseClientHello parses a complete TLS ClientHello handshake message
// (starting at handshake type byte 0x01).
func ParseClientHello(msg []byte) (ClientHelloInfo, error) {
	var out ClientHelloInfo
	if len(msg) < 42 || msg[0] != tlsHandshakeHello {
		return out, ErrBadHello
	}
	msgLen := int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])
	if 4+msgLen > len(msg) {
		return out, ErrBadHello
	}
	b := msg[4 : 4+msgLen]
	// client_version (2) + random (32)
	if len(b) < 35 {
		return out, ErrBadHello
	}
	pos := 34
	// session_id
	sidLen := int(b[pos])
	pos++
	if pos+sidLen+2 > len(b) {
		return out, ErrBadHello
	}
	pos += sidLen
	// cipher_suites
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+csLen+1 > len(b) {
		return out, ErrBadHello
	}
	pos += csLen
	// compression_methods
	cmLen := int(b[pos])
	pos++
	if pos+cmLen > len(b) {
		return out, ErrBadHello
	}
	pos += cmLen
	// No extensions present.
	if pos == len(b) {
		return out, nil
	}
	if pos+2 > len(b) {
		return out, ErrBadHello
	}
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(b) {
		return out, ErrBadHello
	}
	end := pos + extTotal
	for pos+4 <= end {
		extType := binary.BigEndian.Uint16(b[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > end {
			return out, ErrBadHello
		}
		extData := b[pos : pos+extLen]
		pos += extLen
		switch extType {
		case extServerName:
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				p := 2
				for p+3 <= len(extData) && p < 2+listLen {
					nameType := extData[p]
					nameLen := int(binary.BigEndian.Uint16(extData[p+1 : p+3]))
					p += 3
					if p+nameLen > len(extData) {
						break
					}
					if nameType == 0 && out.ServerName == "" {
						out.ServerName = strings.ToLower(strings.TrimSuffix(string(extData[p:p+nameLen]), "."))
					}
					p += nameLen
				}
			}
		case extALPN:
			if len(extData) >= 2 {
				listLen := int(binary.BigEndian.Uint16(extData[0:2]))
				p := 2
				for p < len(extData) && p < 2+listLen {
					pLen := int(extData[p])
					p++
					if pLen == 0 || p+pLen > len(extData) {
						break
					}
					out.ALPN = append(out.ALPN, string(extData[p:p+pLen]))
					p += pLen
				}
			}
		}
	}
	return out, nil
}

type replayConn struct {
	net.Conn
	buf []byte
}

// NewReplayConn returns a net.Conn that yields prefix bytes before reading from conn.
func NewReplayConn(conn net.Conn, prefix []byte) net.Conn {
	if len(prefix) == 0 {
		return conn
	}
	cp := append([]byte(nil), prefix...)
	return &replayConn{Conn: conn, buf: cp}
}

func (r *replayConn) Read(p []byte) (int, error) {
	if len(r.buf) > 0 {
		n := copy(p, r.buf)
		r.buf = r.buf[n:]
		return n, nil
	}
	return r.Conn.Read(p)
}

// FormatProxyProtocolV1 returns an HAProxy PROXY protocol v1 header so an
// upstream loopback proxy (such as Caddy) preserves the real client IP.
func FormatProxyProtocolV1(remote, local net.Addr) []byte {
	srcAP, ok1 := parseAddrPort(remote)
	dstAP, ok2 := parseAddrPort(local)
	if !ok1 || !ok2 {
		return []byte("PROXY UNKNOWN\r\n")
	}
	srcIP := srcAP.Addr().Unmap()
	dstIP := dstAP.Addr().Unmap()
	proto := "TCP6"
	if srcIP.Is4() && dstIP.Is4() {
		proto = "TCP4"
	} else if srcIP.Is4() {
		srcIP = netip.AddrFrom16(srcIP.As16())
	} else if dstIP.Is4() {
		dstIP = netip.AddrFrom16(dstIP.As16())
	}
	return []byte(fmt.Sprintf("PROXY %s %s %s %d %d\r\n", proto, srcIP, dstIP, srcAP.Port(), dstAP.Port()))
}

func parseAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	if ta, ok := addr.(*net.TCPAddr); ok && ta != nil {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			return netip.AddrPortFrom(a, uint16(ta.Port)), true
		}
	}
	ap, err := netip.ParseAddrPort(addr.String())
	return ap, err == nil
}
