package hellcat

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
)

func parseUUID(raw string) ([16]byte, error) {
	var out [16]byte
	s := strings.ReplaceAll(strings.TrimSpace(raw), "-", "")
	if len(s) != 32 {
		return out, fmt.Errorf("invalid UUID %q", raw)
	}
	decoded, err := hex.DecodeString(s)
	if err != nil || len(decoded) != 16 {
		return out, fmt.Errorf("invalid UUID %q", raw)
	}
	copy(out[:], decoded)
	return out, nil
}

func buildVLESSRequest(uuid [16]byte, targetHost string, targetPort uint16, flow string) ([]byte, error) {
	if targetPort == 0 {
		return nil, fmt.Errorf("missing target port")
	}
	packet := make([]byte, 0, 96)
	packet = append(packet, 0x00)       // version
	packet = append(packet, uuid[:]...) // user ID
	if flow == "" {
		packet = append(packet, 0x00) // addons length
	} else {
		// Addons is the protobuf message { string flow = 1; }.
		if len(flow) > 255 {
			return nil, fmt.Errorf("vless flow is too long")
		}
		packet = append(packet, byte(2+len(flow)), 0x0a, byte(len(flow)))
		packet = append(packet, flow...)
	}
	packet = append(packet, 0x01) // command: TCP
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, targetPort)
	packet = append(packet, port...)
	packet, err := appendVLESSAddress(packet, targetHost)
	if err != nil {
		return nil, err
	}
	return packet, nil
}

func appendVLESSAddress(buf []byte, host string) ([]byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 0x01)
			return append(buf, ip4...), nil
		}
		buf = append(buf, 0x03)
		return append(buf, ip.To16()...), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid target domain %q", host)
	}
	buf = append(buf, 0x02, byte(len(host)))
	return append(buf, host...), nil
}

func buildTrojanRequest(password, targetHost string, targetPort uint16) ([]byte, error) {
	if targetPort == 0 {
		return nil, fmt.Errorf("missing target port")
	}
	sum := sha256.Sum224([]byte(password))
	packet := make([]byte, 0, 128)
	packet = append(packet, []byte(hex.EncodeToString(sum[:]))...)
	packet = append(packet, '\r', '\n')
	packet = append(packet, 0x01) // command: TCP
	packet, err := appendTrojanAddress(packet, targetHost)
	if err != nil {
		return nil, err
	}
	port := make([]byte, 2)
	binary.BigEndian.PutUint16(port, targetPort)
	packet = append(packet, port...)
	packet = append(packet, '\r', '\n')
	return packet, nil
}

func appendTrojanAddress(buf []byte, host string) ([]byte, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			buf = append(buf, 0x01)
			return append(buf, ip4...), nil
		}
		buf = append(buf, 0x04)
		return append(buf, ip.To16()...), nil
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid target domain %q", host)
	}
	buf = append(buf, 0x03, byte(len(host)))
	return append(buf, host...), nil
}

func writeAll(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		n, err := conn.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("short write")
		}
		data = data[n:]
	}
	return nil
}

// vlessConn strips the two-byte VLESS response header (version + addons
// length, plus any addons) before exposing the target byte stream.
type vlessConn struct {
	net.Conn
	once sync.Once
	err  error
}

func newVLESSConn(conn net.Conn) net.Conn {
	return &vlessConn{Conn: conn}
}

func (c *vlessConn) Read(p []byte) (int, error) {
	c.once.Do(func() {
		var header [2]byte
		if _, err := io.ReadFull(c.Conn, header[:]); err != nil {
			c.err = err
			return
		}
		if header[0] != 0 {
			c.err = fmt.Errorf("vless: unexpected response version %d", header[0])
			return
		}
		if header[1] > 0 {
			addons := make([]byte, int(header[1]))
			if _, err := io.ReadFull(c.Conn, addons); err != nil {
				c.err = err
			}
		}
	})
	if c.err != nil {
		return 0, c.err
	}
	return c.Conn.Read(p)
}
