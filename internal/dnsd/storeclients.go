package dnsd

import (
	"net/netip"

	"selene/internal/store"
)

// StoreClients resuelve cliente y política desde SQLite en cada consulta, de
// modo que un cambio guardado en la UI rige de inmediato. Si la carga resulta
// cara se le agrega una caché invalidada por los cambios de reglas.
type StoreClients struct{ Store *store.Store }

func (c StoreClients) Lookup(ip netip.Addr) (ClientPolicy, bool) {
	id, err := c.Store.ClientIDByIP(ip.String())
	if err != nil {
		return ClientPolicy{}, false
	}
	p, err := c.Store.LoadPolicy(id)
	if err != nil {
		return ClientPolicy{}, false
	}
	return ClientPolicy{ID: id, Policy: p}, true
}
