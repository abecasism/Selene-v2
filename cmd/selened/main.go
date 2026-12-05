// selened: plano de datos de Macgtw (firewall, DNS con política, registro).
//
// Todos los subcomandos leen /etc/selene/selene.toml (o --config).
//
//	selened run                          demonio
//	selened hook add|old|del MAC IP [HOST]   hook de dnsmasq (dhcp-script)
//	selened gen dnsmasq                  imprime la configuración de dnsmasq
//	selened ctl <comando> ...            administración por CLI (hasta que exista la UI)
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"selene/internal/config"
	"selene/internal/daemon"
	"selene/internal/fw"
	"selene/internal/policy"
	"selene/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "archivo de configuración")
	fs.Parse(args)
	cfg, err := config.Load(*cfgPath, true)
	if err != nil {
		fatal(err)
	}
	switch cmd {
	case "run":
		run(cfg)
	case "hook":
		hook(cfg, fs.Args())
	case "gen":
		gen(cfg, fs.Args())
	case "check":
		check(cfg)
	case "ctl":
		ctl(cfg, fs.Args())
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "uso: selened run|hook|gen|ctl [--config archivo] ...")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func run(cfg config.Config) {
	gw, _, _ := cfg.GatewayPrefix()
	srcs, _ := cfg.AdminPrefixes()
	dcfg := daemon.Config{
		DBPath: cfg.DB, SockPath: cfg.Sock, Gateway: gw, Upstream: cfg.DNS.Upstream,
		Retention: time.Duration(cfg.Log.RetentionDays) * 24 * time.Hour,
		Fw: fw.Config{
			DevIf: cfg.Network.DevIf, UplinkIf: cfg.Network.UplinkIf, MgmtIf: cfg.Network.MgmtIf,
			AdminSrc: srcs, AdminTCP: cfg.Admin.TCP,
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	if err := daemon.Run(ctx, dcfg, log); err != nil {
		fatal(err)
	}
}

func gen(cfg config.Config, a []string) {
	if len(a) != 1 {
		fatal(fmt.Errorf("uso: gen dnsmasq|nft-boot|interfaces"))
	}
	switch a[0] {
	case "dnsmasq":
		out, err := cfg.Dnsmasq()
		if err != nil {
			fatal(err)
		}
		fmt.Print(out)
	case "nft-boot":
		fmt.Print(fw.BootSkeleton())
	case "interfaces":
		out, err := cfg.Interfaces()
		if err != nil {
			fatal(err)
		}
		fmt.Print(out)
	default:
		fatal(fmt.Errorf("uso: gen dnsmasq|nft-boot|interfaces"))
	}
}

// check verifica que la máquina permita arrancar selened (lo usa el servicio).
func check(cfg config.Config) {
	findings := daemon.Check(cfg, daemon.SystemProbe())
	for _, f := range findings {
		mark := map[string]string{"ok": "  ok ", "warn": " aviso", "error": " ERROR"}[f.Level]
		fmt.Printf("%s %s\n", mark, f.Msg)
	}
	if daemon.HasErrors(findings) {
		os.Exit(1)
	}
	fmt.Println("configuración y entorno correctos")
}

// warnRoot avisa cuando se toca la base como root pero pertenece a otro
// usuario: SQLite crearía archivos -wal/-shm con dueño root y el servicio, que
// corre como "selene", dejaría de poder abrir la base.
func warnRoot(dbPath string) {
	if os.Geteuid() != 0 {
		return
	}
	if fi, err := os.Stat(dbPath); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Uid != 0 {
			fmt.Fprintln(os.Stderr, "aviso: estás usando root sobre una base que pertenece a otro usuario; usa «selenectl» (o su-exec selene) para no dejar archivos con dueño root")
		}
	}
}

// hook lo invoca dnsmasq en cada evento de lease: init, add, old o del.
func hook(cfg config.Config, a []string) {
	if len(a) == 0 || (a[0] != "add" && a[0] != "old") {
		return // init, del...: el cliente conserva su registro aunque venza el lease
	}
	if len(a) < 3 {
		fatal(fmt.Errorf("uso: hook add|old MAC IP [HOST]"))
	}
	host := ""
	if len(a) > 3 {
		host = a[3]
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		fatal(err)
	}
	defer st.Close()
	if _, err := st.UpsertClient(a[1], a[2], host, time.Now()); err != nil {
		fatal(err)
	}
	// Un cambio de IP de un cliente habilitado exige resincronizar; si
	// selened no está corriendo no pasa nada (sincroniza al arrancar).
	_ = daemon.Poke(cfg.Sock)
}

func parsePort(s string) (uint16, error) {
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("puerto inválido %q", s)
	}
	return uint16(n), nil
}

func ctl(cfg config.Config, a []string) {
	if len(a) == 0 {
		fatal(fmt.Errorf("uso: ctl clients|state|tpl-new|tpl-assign|rule-add|rule-del|publish|unpublish|published|events|backup|sync"))
	}
	warnRoot(cfg.DB)
	st, err := store.Open(cfg.DB)
	if err != nil {
		fatal(err)
	}
	defer st.Close()
	sync := func() {
		if err := daemon.Poke(cfg.Sock); err != nil {
			fmt.Fprintln(os.Stderr, "aviso: no pude sincronizar el firewall:", err)
		}
	}
	need := func(n int, use string) {
		if len(a) < n {
			fatal(fmt.Errorf("uso: ctl %s", use))
		}
	}
	client := func(ref string) int64 {
		id, err := st.ClientByRef(ref)
		if err != nil {
			fatal(fmt.Errorf("cliente %q: %w", ref, err))
		}
		return id
	}
	switch a[0] {
	case "clients":
		rows, err := st.Snapshot()
		if err != nil {
			fatal(err)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tMAC\tIP\tHOST\tESTADO\tREGLAS(c/t)")
		for _, r := range rows {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%s\t%d/%d\n", r.ID, r.MAC, r.IP, r.Hostname, r.State, len(r.Client), len(r.Template))
		}
		tw.Flush()
	case "state":
		need(3, "state <id|mac|ip> enabled|disabled|pending")
		if err := st.SetState(client(a[1]), store.State(a[2])); err != nil {
			fatal(err)
		}
		sync()
	case "tpl-new":
		need(2, "tpl-new <nombre>")
		id, err := st.CreateTemplate(a[1], "")
		if err != nil {
			fatal(err)
		}
		fmt.Println("plantilla", id)
	case "tpl-assign":
		need(3, "tpl-assign <cliente> <plantilla>")
		tid, err := st.TemplateByName(a[2])
		if err != nil {
			fatal(err)
		}
		if err := st.AssignTemplate(client(a[1]), tid); err != nil {
			fatal(err)
		}
		sync()
	case "rule-add":
		need(4, "rule-add <cliente|tpl:NOMBRE> allow|block <patrón> [tcp|udp[:puerto]]")
		var o store.Owner
		if n, ok := strings.CutPrefix(a[1], "tpl:"); ok {
			if o.TemplateID, err = st.TemplateByName(n); err != nil {
				fatal(err)
			}
		} else {
			o.ClientID = client(a[1])
		}
		r := policy.Rule{Action: policy.Action(a[2]), Pattern: a[3]}
		switch {
		case strings.Contains(a[3], "/"):
			r.Kind = policy.KindCIDR
		default:
			if _, err := netip.ParseAddr(a[3]); err == nil {
				r.Kind = policy.KindIP
			} else {
				r.Kind = policy.KindDomain
			}
		}
		if len(a) > 4 {
			proto, port, _ := strings.Cut(a[4], ":")
			r.Proto = proto
			if port != "" {
				if r.Port, err = parsePort(port); err != nil {
					fatal(err)
				}
			}
		}
		id, err := st.AddRule(o, r, time.Now())
		if err != nil {
			fatal(err)
		}
		fmt.Println("regla", id)
		sync()
	case "rule-del":
		need(2, "rule-del <id>")
		id, err := strconv.ParseInt(a[1], 10, 64)
		if err != nil {
			fatal(err)
		}
		if err := st.DeleteRule(id); err != nil {
			fatal(err)
		}
		sync()
	case "publish":
		need(5, "publish <cliente> tcp|udp <puerto-en-macgtw> <puerto-del-cliente>")
		if a[2] != "tcp" && a[2] != "udp" {
			fatal(fmt.Errorf("protocolo inválido %q", a[2]))
		}
		hp, err := parsePort(a[3])
		if err != nil {
			fatal(err)
		}
		cp, err := parsePort(a[4])
		if err != nil {
			fatal(err)
		}
		// Un puerto que Macgtw usa para administrarse no puede publicarse: el
		// DNAT lo desviaría hacia el cliente.
		if a[2] == "tcp" && slices.Contains(cfg.Admin.TCP, hp) {
			fatal(fmt.Errorf("el puerto %d es de administración de Macgtw (admin.tcp)", hp))
		}
		id, err := st.AddPublished(client(a[1]), a[2], hp, cp)
		if err != nil {
			fatal(err)
		}
		fmt.Println("publicado", id)
		sync()
	case "unpublish":
		need(2, "unpublish <id>")
		id, err := strconv.ParseInt(a[1], 10, 64)
		if err != nil {
			fatal(err)
		}
		if err := st.DeletePublished(id); err != nil {
			fatal(err)
		}
		sync()
	case "published":
		rows, err := st.ListPublished()
		if err != nil {
			fatal(err)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tPROTO\tMACGTW\tCLIENTE\tACTIVO")
		for _, p := range rows {
			fmt.Fprintf(tw, "%d\t%s\t:%d\t%s:%d\t%t\n", p.ID, p.Proto, p.HostPort, p.ClientIP, p.ClientPort, p.Enabled)
		}
		tw.Flush()
	case "events":
		n := 30
		if len(a) > 1 {
			n, _ = strconv.Atoi(a[1])
		}
		evs, err := st.ListEvents(store.EventFilter{Limit: n})
		if err != nil {
			fatal(err)
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ÚLTIMA\tVECES\tCLIENTE\tTIPO\tDOMINIO\tDESTINO\tPROTO\tRESULTADO\tNIVEL\tREGLA")
		for i := len(evs) - 1; i >= 0; i-- {
			e := evs[i]
			res := "BLOQUEADO"
			if e.Allowed {
				res = "permitido"
			}
			dst := e.DstIP
			if e.Port != 0 {
				dst = fmt.Sprintf("%s:%d", e.DstIP, e.Port)
			}
			fmt.Fprintf(tw, "%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%d\n", e.TS.Format("15:04:05"), e.Count, e.SrcIP, e.Source, e.Domain, dst, e.Proto, res, e.Level, e.RuleID)
		}
		tw.Flush()
	case "backup":
		need(2, "backup <archivo>")
		if err := st.Backup(a[1]); err != nil {
			fatal(err)
		}
		fmt.Println("respaldo de la base en", a[1])
	case "sync":
		if err := daemon.Poke(cfg.Sock); err != nil {
			fatal(err)
		}
	default:
		fatal(fmt.Errorf("comando desconocido %q", a[0]))
	}
}
