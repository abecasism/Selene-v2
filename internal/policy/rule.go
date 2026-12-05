// Package policy implementa el modelo de reglas de Selene y su motor de
// evaluación. No depende de red, base de datos ni nftables: es lógica pura.
package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

type Action string

const (
	Allow Action = "allow"
	Block Action = "block"
)

type Kind string

const (
	KindDomain Kind = "domain" // exacto, "*.x.com" o "**"
	KindIP     Kind = "ip"     // una dirección
	KindCIDR   Kind = "cidr"   // un prefijo
)

// AnyPattern es el comodín "Internet pública".
const AnyPattern = "**"

// Rule es una regla tal como se guarda (cliente o plantilla).
type Rule struct {
	ID      int64
	Action  Action
	Kind    Kind
	Pattern string
	Proto   string // "", "tcp" o "udp"
	Port    uint16 // 0 = cualquiera
	Comment string
}

// Normalize valida la regla y devuelve su forma canónica.
func (r Rule) Normalize() (Rule, error) {
	if r.Action != Allow && r.Action != Block {
		return r, fmt.Errorf("acción inválida %q", r.Action)
	}
	r.Proto = strings.ToLower(r.Proto)
	if r.Proto != "" && r.Proto != "tcp" && r.Proto != "udp" {
		return r, fmt.Errorf("protocolo inválido %q", r.Proto)
	}
	if r.Port != 0 && r.Proto == "" {
		return r, errors.New("un puerto requiere protocolo")
	}
	switch r.Kind {
	case KindDomain:
		p, err := normalizeDomainPattern(r.Pattern)
		if err != nil {
			return r, err
		}
		r.Pattern = p
	case KindIP:
		a, err := netip.ParseAddr(strings.TrimSpace(r.Pattern))
		if err != nil {
			return r, fmt.Errorf("IP inválida %q", r.Pattern)
		}
		r.Pattern = a.Unmap().String()
	case KindCIDR:
		p, err := netip.ParsePrefix(strings.TrimSpace(r.Pattern))
		if err != nil {
			return r, fmt.Errorf("CIDR inválido %q", r.Pattern)
		}
		r.Pattern = p.Masked().String()
	default:
		return r, fmt.Errorf("tipo inválido %q", r.Kind)
	}
	return r, nil
}

func normalizeDomainPattern(p string) (string, error) {
	p = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "."))
	if p == AnyPattern {
		return p, nil
	}
	name := strings.TrimPrefix(p, "*.")
	if name == "" || len(p) > 253 {
		return "", fmt.Errorf("dominio inválido %q", p)
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("dominio inválido %q", p)
		}
		for _, c := range label {
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return "", fmt.Errorf("dominio inválido %q (usar punycode para IDN, y '*' solo como prefijo '*.')", p)
			}
		}
	}
	return p, nil
}

// NormalizeDomain deja un nombre consultado en minúsculas y sin punto final.
func NormalizeDomain(d string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
}

// GuessKind deduce el tipo de un patrón escrito por una persona: con "/" es un
// CIDR, una dirección válida es una IP y cualquier otra cosa es un dominio.
func GuessKind(pattern string) Kind {
	pattern = strings.TrimSpace(pattern)
	if strings.Contains(pattern, "/") {
		return KindCIDR
	}
	if _, err := netip.ParseAddr(pattern); err == nil {
		return KindIP
	}
	return KindDomain
}
