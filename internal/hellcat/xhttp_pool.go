// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.
//
// XHTTP xmux-style client pooling follows Xray-core (MPL-2.0).

package hellcat

import (
	"crypto/rand"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"sync"
	"time"
)

type xhttpCarrier struct {
	client       *http.Client
	closer       func()
	running      int
	leftUsage    int
	leftRequests int
	unreusableAt time.Time
	retired      bool
	closed       bool
}

type xhttpPool struct {
	mu             sync.Mutex
	ep             *Endpoint
	useH2          bool
	useH3          bool
	xmux           xhttpXmuxConfig
	maxConcurrency int
	maxConnections int
	carriers       []*xhttpCarrier
	closed         bool
}

func newXHTTPPool(ep *Endpoint, useH2, useH3 bool, xmux *xhttpXmuxConfig) *xhttpPool {
	cfg := xhttpXmuxConfig{
		MaxConnections:   xhttpRange{3, 3},
		HMaxRequestTimes: xhttpRange{600, 900},
		HMaxReusableSecs: xhttpRange{1800, 3000},
	}
	if xmux != nil {
		cfg = *xmux
	}
	return &xhttpPool{
		ep:             ep,
		useH2:          useH2,
		useH3:          useH3,
		xmux:           cfg,
		maxConcurrency: cfg.MaxConcurrency.rand(),
		maxConnections: cfg.MaxConnections.rand(),
	}
}

func (p *xhttpPool) newCarrierLocked() (*xhttpCarrier, error) {
	client, closer, err := newXHTTPClient(p.ep, p.useH2, p.useH3)
	if err != nil {
		return nil, err
	}
	c := &xhttpCarrier{client: client, closer: closer, leftUsage: -1, leftRequests: math.MaxInt32}
	if x := p.xmux.CMaxReuseTimes.rand(); x > 0 {
		c.leftUsage = x - 1
	}
	if x := p.xmux.HMaxRequestTimes.rand(); x > 0 {
		c.leftRequests = x
	}
	if x := p.xmux.HMaxReusableSecs.rand(); x > 0 {
		c.unreusableAt = time.Now().Add(time.Duration(x) * time.Second)
	}
	p.carriers = append(p.carriers, c)
	return c, nil
}

func (p *xhttpPool) acquire() (*xhttpCarrier, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, errXHTTPPoolClosed
	}
	now := time.Now()
	live := p.carriers[:0]
	for _, c := range p.carriers {
		expired := (!c.unreusableAt.IsZero() && now.After(c.unreusableAt)) ||
			c.leftUsage == 0 || c.leftRequests <= 0
		if c.closed || expired {
			c.retired = true
			if c.running == 0 {
				c.close()
			}
			continue
		}
		live = append(live, c)
	}
	p.carriers = live
	if len(p.carriers) == 0 {
		return p.newCarrierLocked()
	}
	if p.maxConnections > 0 && len(p.carriers) < p.maxConnections {
		if c, err := p.newCarrierLocked(); err == nil {
			c.running++
			p.decrementLocked(c)
			return c, nil
		}
	}
	candidates := p.carriers
	if p.maxConcurrency > 0 {
		candidates = make([]*xhttpCarrier, 0, len(p.carriers))
		for _, c := range p.carriers {
			if c.running < p.maxConcurrency {
				candidates = append(candidates, c)
			}
		}
	}
	if len(candidates) == 0 {
		c, err := p.newCarrierLocked()
		if err != nil {
			return nil, err
		}
		c.running++
		p.decrementLocked(c)
		return c, nil
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(len(candidates))))
	idx := 0
	if err == nil {
		idx = int(n.Int64())
	}
	c := candidates[idx]
	c.running++
	p.decrementLocked(c)
	return c, nil
}

func (p *xhttpPool) decrementLocked(c *xhttpCarrier) {
	if c.leftUsage > 0 {
		c.leftUsage--
	}
	if c.leftRequests > 0 {
		c.leftRequests--
	}
}

func (p *xhttpPool) release(c *xhttpCarrier) {
	if c == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if c.running > 0 {
		c.running--
	}
	if c.retired && c.running == 0 {
		c.close()
	} else if c.running == 0 && (c.leftUsage == 0 || c.leftRequests <= 0 ||
		(!c.unreusableAt.IsZero() && time.Now().After(c.unreusableAt))) {
		c.retired = true
		c.close()
	}
}

func (c *xhttpCarrier) close() {
	if c.closed {
		return
	}
	c.closed = true
	if c.closer != nil {
		c.closer()
	}
}

func (p *xhttpPool) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	for _, c := range p.carriers {
		c.close()
	}
	p.carriers = nil
}

var errXHTTPPoolClosed = &xhttpPoolClosedError{}

type xhttpPoolClosedError struct{}

func (*xhttpPoolClosedError) Error() string { return "xhttp: client pool is closed" }

func (ep *Endpoint) initXHTTPPools() error {
	cfg := ep.XHTTP
	if cfg == nil {
		cfg = buildXHTTPConfigDefaults(ep)
		ep.XHTTP = cfg
	}
	h3 := cfg.H3 && ep.Reality == nil
	useH2 := ep.TLS || ep.Reality != nil
	if h3 {
		useH2 = false
		if len(ep.Upstreams) > 0 {
			return fmt.Errorf("xhttp: HTTP/3 cannot be used with -proxy chains")
		}
	}
	ep.xhttpUploadPool = newXHTTPPool(ep, useH2, h3, cfg.Xmux)
	if cfg.Download != nil {
		dl := cfg.Download
		if dl.H3 && len(ep.Upstreams) > 0 {
			return fmt.Errorf("xhttp: downloadSettings HTTP/3 cannot be used with -proxy chains")
		}
		dlEp := &Endpoint{
			Proto:     "xhttp",
			Server:    dl.Server,
			Port:      dl.Port,
			TLS:       dl.UseTLS,
			SNI:       dl.SNI,
			Insecure:  ep.Insecure || dl.Insecure,
			Upstreams: ep.Upstreams,
		}
		dlH3 := dl.H3
		dlH2 := dl.UseTLS && !dlH3
		ep.xhttpDownloadPool = newXHTTPPool(dlEp, dlH2, dlH3, dl.Config.Xmux)
	}
	return nil
}
