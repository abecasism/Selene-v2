package dnsd

import (
	"context"
	"errors"

	"github.com/miekg/dns"
)

// UDPUpstream reenvía a uno o más resolvedores (host:puerto) en orden,
// reintentando por TCP si la respuesta viene truncada.
type UDPUpstream struct{ Addrs []string }

func (u UDPUpstream) Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	var last error = errors.New("sin resolvedores upstream")
	for _, a := range u.Addrs {
		c := &dns.Client{Net: "udp"}
		r, _, err := c.ExchangeContext(ctx, m, a)
		if err == nil && r.Truncated {
			c.Net = "tcp"
			r, _, err = c.ExchangeContext(ctx, m, a)
		}
		if err == nil {
			return r, nil
		}
		last = err
	}
	return nil, last
}
