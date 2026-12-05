package fw

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"time"
)

// NFT ejecuta scripts con el binario nft (-f - lee de stdin; cada ejecución
// es una transacción atómica).
type NFT struct{ Bin string }

func (n NFT) bin() string {
	if n.Bin == "" {
		return "nft"
	}
	return n.Bin
}

func (n NFT) run(ctx context.Context, script string, args ...string) error {
	cmd := exec.CommandContext(ctx, n.bin(), append(args, "-f", "-")...)
	cmd.Stdin = bytes.NewBufferString(script)
	var out bytes.Buffer
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("nft: %w: %s", err, out.String())
	}
	return nil
}

func (n NFT) Apply(ctx context.Context, script string) error { return n.run(ctx, script) }

// Check valida la sintaxis sin aplicar (nft -c).
func (n NFT) Check(ctx context.Context, script string) error { return n.run(ctx, script, "-c") }

// Allow abre cliente -> destino durante ttl. Implementa dnsd.Opener.
// "destroy" más "add" refresca el timeout si el elemento ya existía.
func (n NFT) Allow(ctx context.Context, client, dst netip.Addr, ttl time.Duration) error {
	if !client.Is4() || !dst.Is4() {
		return fmt.Errorf("solo IPv4: %v -> %v", client, dst)
	}
	secs := int(ttl.Round(time.Second) / time.Second)
	if secs < 1 {
		secs = 1
	}
	s := fmt.Sprintf("destroy element inet %[1]s allowed4 { %[2]s . %[3]s }\nadd element inet %[1]s allowed4 { %[2]s . %[3]s timeout %[4]ds }\n",
		Table, client, dst, secs)
	return n.Apply(ctx, s)
}

// DropConntrack corta las conexiones existentes de un cliente (necesario al
// deshabilitarlo o bloquearle algo: ct established seguiría pasando).
func (n NFT) DropConntrack(ctx context.Context, client netip.Addr) error {
	out, err := exec.CommandContext(ctx, "conntrack", "-D", "-s", client.String()).CombinedOutput()
	if err != nil && !bytes.Contains(out, []byte("0 flow entries")) {
		// conntrack -D devuelve error si no había nada que borrar.
		if bytes.Contains(out, []byte("No such file")) || len(out) == 0 {
			return nil
		}
		return fmt.Errorf("conntrack: %w: %s", err, out)
	}
	return nil
}

// RevokeClient borra las entradas dinámicas (allowed4) de un cliente. Se usa
// cuando su política se vuelve más estricta: lo abierto por el DNS bajo la
// política anterior no debe sobrevivir. Falla cerrado: lo que siga permitido
// se reabre en la próxima consulta DNS del cliente.
func (n NFT) RevokeClient(ctx context.Context, client netip.Addr) error {
	out, err := exec.CommandContext(ctx, n.bin(), "-j", "list", "set", "inet", Table, "allowed4").Output()
	if err != nil {
		return fmt.Errorf("nft list allowed4: %w", err)
	}
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return err
	}
	var script bytes.Buffer
	for _, item := range doc.Nftables {
		if item.Set == nil {
			continue
		}
		for _, raw := range item.Set.Elem {
			// Cada elemento es {"elem":{"val":{"concat":[src,dst]},...}} o,
			// sin timeout, {"concat":[src,dst]}.
			var e struct {
				Elem *struct {
					Val struct {
						Concat []string `json:"concat"`
					} `json:"val"`
				} `json:"elem"`
				Concat []string `json:"concat"`
			}
			if err := json.Unmarshal(raw, &e); err != nil {
				return err
			}
			c := e.Concat
			if e.Elem != nil {
				c = e.Elem.Val.Concat
			}
			if len(c) == 2 && c[0] == client.String() {
				fmt.Fprintf(&script, "delete element inet %s allowed4 { %s . %s }\n", Table, c[0], c[1])
			}
		}
	}
	if script.Len() == 0 {
		return nil
	}
	return n.Apply(ctx, script.String())
}

// HasBase dice si el firewall completo de Selene está cargado (y no solo el
// esqueleto de arranque, o nada). Lo comprueba por la cadena dev_out.
func (n NFT) HasBase(ctx context.Context) bool {
	cmd := exec.CommandContext(ctx, n.bin(), "list", "chain", "inet", Table, "dev_out")
	return cmd.Run() == nil
}
