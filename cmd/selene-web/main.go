// selene-web: interfaz de administración de Selene (HTTPS).
//
//	selene-web run [--config archivo]
//	selene-web set-password [--config archivo] [--stdin]
package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"

	"golang.org/x/term"

	"selene/internal/config"
	"selene/internal/store"
	"selene/internal/web"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	cmd := os.Args[1]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", config.DefaultPath, "archivo de configuración")
	stdin := fs.Bool("stdin", false, "set-password: leer la contraseña de la entrada estándar (para scripts)")
	fs.Parse(os.Args[2:])
	cfg, err := config.Load(*cfgPath, true)
	if err != nil {
		fatal(err)
	}
	if cmd == "set-password" && os.Geteuid() == 0 {
		if fi, err := os.Stat(cfg.DB); err == nil {
			if sys, ok := fi.Sys().(*syscall.Stat_t); ok && sys.Uid != 0 {
				fmt.Fprintln(os.Stderr, "aviso: estás usando root sobre una base que pertenece a otro usuario; usa «selene-passwd» (o su-exec selene) para no dejar archivos con dueño root")
			}
		}
	}
	st, err := store.Open(cfg.DB)
	if err != nil {
		fatal(err)
	}
	defer st.Close()
	switch cmd {
	case "run":
		run(cfg, st)
	case "set-password":
		setPassword(st, *stdin)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "uso: selene-web run|set-password [--config archivo]")
	os.Exit(2)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "error:", err)
	os.Exit(1)
}

func setPassword(st *store.Store, fromStdin bool) {
	var pw string
	if fromStdin {
		line, err := bufio.NewReader(os.Stdin).ReadString('\n')
		if err != nil && line == "" {
			fatal(errors.New("no se recibió ninguna contraseña por la entrada estándar"))
		}
		pw = strings.TrimRight(line, "\r\n")
	} else {
		fmt.Fprint(os.Stderr, "Nueva contraseña de administración: ")
		a, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			fatal(err)
		}
		fmt.Fprint(os.Stderr, "Repítela: ")
		b, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			fatal(err)
		}
		if string(a) != string(b) {
			fatal(errors.New("las contraseñas no coinciden"))
		}
		pw = string(a)
	}
	if err := web.SetPassword(st, pw); err != nil {
		fatal(err)
	}
	fmt.Println("Contraseña guardada. Las sesiones abiertas quedaron cerradas.")
}

func run(cfg config.Config, st *store.Store) {
	log := slog.New(slog.NewTextHandler(os.Stdout, nil))
	srv, err := web.New(st, cfg, log)
	if err != nil {
		fatal(err)
	}
	defer srv.Close()
	if !cfg.Web.Auth {
		log.Warn("autenticación DESACTIVADA (web.auth = false): quien llegue a la UI la controla; solo se atiende por IP",
			"admin.sources", cfg.Admin.Sources)
	}
	cert, fp, err := web.EnsureCert(cfg.Web.TLSDir)
	if err != nil {
		fatal(err)
	}
	hs := &http.Server{
		Addr: cfg.Web.Listen, Handler: srv.Handler(),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}},
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 60 * time.Second, IdleTimeout: 2 * time.Minute,
		MaxHeaderBytes: 16 << 10,
	}
	log.Info("selene-web en marcha", "listen", cfg.Web.Listen, "sha256", fp)
	if err := hs.ListenAndServeTLS("", ""); err != nil {
		fatal(err)
	}
}
