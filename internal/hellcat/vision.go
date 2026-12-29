// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// REALITY/Vision wire behavior follows Xray-core (MPL-2.0).

package hellcat

import (
	"bytes"
	"net"
	"sync"
)

type visionState int

const (
	visionNeedUUID visionState = iota
	visionHeader
	visionContent
	visionPadding
	visionRaw
)

// visionConn decodes the XTLS Vision padding that a VLESS server in
// flow=xtls-rprx-vision mode applies to its downlink. Our upload is sent as-is;
// Xray's VisionReader accepts it, while the padded downlink must be unpadded
// before HTTP/TLS sees it.
type visionConn struct {
	net.Conn

	uuid [16]byte
	mu   sync.Mutex

	state      visionState
	in         []byte
	out        []byte
	header     [5]byte
	headerN    int
	command    byte
	contentRem int
	paddingRem int
}

func newVisionConn(conn net.Conn, uuid [16]byte) net.Conn {
	return &visionConn{Conn: conn, uuid: uuid, state: visionNeedUUID}
}

func (c *visionConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for len(c.out) == 0 {
		if len(c.in) > 0 {
			c.process()
			if len(c.out) > 0 {
				break
			}
		}
		raw := make([]byte, 32*1024)
		n, err := c.Conn.Read(raw)
		if n > 0 {
			c.in = append(c.in, raw[:n]...)
			c.process()
		}
		if err != nil {
			if len(c.out) > 0 {
				break
			}
			return 0, err
		}
	}
	n := copy(p, c.out)
	c.out = c.out[n:]
	return n, nil
}

func (c *visionConn) process() {
	for len(c.in) > 0 {
		switch c.state {
		case visionNeedUUID:
			if len(c.in) < 16 {
				return
			}
			if bytes.Equal(c.in[:16], c.uuid[:]) {
				c.in = c.in[16:]
				c.state = visionHeader
				c.headerN = 0
			} else {
				c.state = visionRaw
			}
		case visionHeader:
			take := 5 - c.headerN
			if take > len(c.in) {
				take = len(c.in)
			}
			copy(c.header[c.headerN:], c.in[:take])
			c.headerN += take
			c.in = c.in[take:]
			if c.headerN < 5 {
				return
			}
			c.command = c.header[0]
			c.contentRem = int(c.header[1])<<8 | int(c.header[2])
			c.paddingRem = int(c.header[3])<<8 | int(c.header[4])
			c.headerN = 0
			switch {
			case c.contentRem > 0:
				c.state = visionContent
			case c.paddingRem > 0:
				c.state = visionPadding
			default:
				c.finishBlock()
			}
		case visionContent:
			take := c.contentRem
			if take > len(c.in) {
				take = len(c.in)
			}
			c.out = append(c.out, c.in[:take]...)
			c.in = c.in[take:]
			c.contentRem -= take
			if c.contentRem > 0 {
				return
			}
			if c.paddingRem > 0 {
				c.state = visionPadding
			} else {
				c.finishBlock()
			}
		case visionPadding:
			take := c.paddingRem
			if take > len(c.in) {
				take = len(c.in)
			}
			c.in = c.in[take:]
			c.paddingRem -= take
			if c.paddingRem > 0 {
				return
			}
			c.finishBlock()
		case visionRaw:
			c.out = append(c.out, c.in...)
			c.in = nil
			return
		}
	}
}

func (c *visionConn) finishBlock() {
	if c.command == 0 {
		c.state = visionHeader
		c.headerN = 0
		return
	}
	c.state = visionRaw
}
