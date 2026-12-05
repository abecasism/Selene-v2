// fwdump: herramienta de desarrollo. Imprime el script nftables (Base + Sync)
// para la configuración del laboratorio, para revisarlo o aplicarlo a mano.
package main

import (
	"fmt"
	"log"
	"net/netip"

	"selene/internal/fw"
	"selene/internal/policy"
)

func main() {
	cfg := fw.Config{
		DevIf: "eth1", UplinkIf: "eth0", MgmtIf: "eth2",
		AdminSrc: []netip.Prefix{netip.MustParsePrefix("10.90.0.0/24")},
		AdminTCP: []uint16{22, 8443},
	}
	st := fw.State{
		Clients: []fw.Client{{
			MAC: "08:00:27:72:54:d9", IP: netip.MustParseAddr("192.168.128.1"), Enabled: true,
			Client: []policy.Rule{{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "**"}},
		}},
		Published: []fw.Published{{Proto: "tcp", HostPort: 8080, ClientIP: netip.MustParseAddr("192.168.128.1"), ClientPort: 22, Enabled: true}},
	}
	base, err := fw.Base(cfg)
	if err != nil {
		log.Fatal(err)
	}
	sync, err := fw.Sync(cfg, st)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(base, sync)
}
