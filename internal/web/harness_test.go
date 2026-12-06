package web

import (
	"fmt"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"selene/internal/sshx/sshxtest"
)

// TestHarnessTerminalLayout NO es una prueba automática: levanta la UI real con
// un SSH de prueba en proceso para poder mirarla (o medirla) con un navegador.
//
//	SELENE_HARNESS_ADDR=127.0.0.1:18443 go test -run TestHarnessTerminalLayout -v ./internal/web
//
// Imprime la URL del terminal y atiende hasta SELENE_HARNESS_SECS (120 por
// defecto). /debug/size responde "columnas filas": lo que el programa remoto
// recibió del pty, igual que mostraría «stty size». Sin autenticación (solo
// escucha donde se le indique, úsalo en 127.0.0.1).
func TestHarnessTerminalLayout(t *testing.T) {
	addr := os.Getenv("SELENE_HARNESS_ADDR")
	if addr == "" {
		t.Skip("SELENE_HARNESS_ADDR no definido")
	}
	secs, _ := strconv.Atoi(os.Getenv("SELENE_HARNESS_SECS"))
	if secs == 0 {
		secs = 120
	}
	e := newNoAuth(t)
	e.session()
	if ms, _ := strconv.Atoi(os.Getenv("SELENE_HARNESS_PING_MS")); ms > 0 {
		e.srv.termPing = time.Duration(ms) * time.Millisecond // latido más rápido para probar cortes
	}
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/size", func(w http.ResponseWriter, r *http.Request) {
		c, rows := srv.Size()
		fmt.Fprintf(w, "%d %d", c, rows)
	})
	mux.HandleFunc("/debug/drop", func(w http.ResponseWriter, r *http.Request) {
		srv.DropConnections() // como una VM que se apaga: corta la conexión SSH
		fmt.Fprint(w, "ok")
	})
	mux.Handle("/", e.h)
	go http.ListenAndServe(addr, mux)
	fmt.Printf("HARNESS http://%s/clients/%d/terminal puerto-ssh=%d\n", addr, id, srv.Port)
	time.Sleep(time.Duration(secs) * time.Second)
}
