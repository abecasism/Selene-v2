package syncer

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"selene/internal/sshx"
	"selene/internal/sshx/sshxtest"
)

type hkStore struct {
	mu sync.Mutex
	hk map[int64]string
}

func (h *hkStore) HostKey(id int64) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hk[id], nil
}
func (h *hkStore) SetHostKey(id int64, l string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.hk == nil {
		h.hk = map[int64]string{}
	}
	h.hk[id] = l
	return nil
}

func sftpFS(t *testing.T, root string) *SFTPFS {
	t.Helper()
	srv := sshxtest.New(t, "")
	m, err := sshx.NewManager(t.TempDir(), &hkStore{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Shutdown)
	srv.Authorize(t, m.PublicKey())
	c, err := m.Connect(context.Background(), sshx.Target{ClientID: 1, Host: srv.Host, Port: srv.Port, User: "u",
		Trust: ssh.FingerprintSHA256(srv.HostKey.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	cl, err := c.SFTP()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cl.Close() })
	return NewSFTP(cl, root, "cliente:"+root)
}

func TestSFTPToLocalAndBack(t *testing.T) {
	cliente, host := t.TempDir(), t.TempDir()
	write(t, cliente, "proyecto/main.go", "package main", t0)
	write(t, cliente, "proyecto/lib/util.go", "package lib", t0)
	write(t, cliente, "README", "léeme", t0)
	os.Chmod(filepath.Join(cliente, "README"), 0o600)
	os.Symlink("/etc/passwd", filepath.Join(cliente, "enlace"))
	write(t, host, "viejo.txt", "sobra", t0)

	c := sftpFS(t, cliente)
	h := local(t, host, false)

	// cliente -> host
	p, res := run(t, c, h, Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	got := tree(t, host)
	if got["proyecto/lib/util.go"] != "package lib" || got["README"] != "léeme" {
		t.Fatalf("host: %v", got)
	}
	if _, ok := got["viejo.txt"]; ok {
		t.Error("lo que sobra en el destino se borra")
	}
	if _, ok := got["enlace"]; ok {
		t.Error("el enlace simbólico del cliente no debe llegar al host")
	}
	if p.Stats.Skipped != 1 {
		t.Errorf("el enlace debe figurar como omitido: %+v", p.Stats)
	}
	if p2, _ := run(t, c, h, Options{}); p2.Changes() {
		t.Fatalf("segunda corrida sin cambios: %+v", p2.Stats)
	}

	// host -> cliente: se modifica en el host y se envía de vuelta
	write(t, host, "proyecto/main.go", "package main // editado", t0.Add(time.Hour))
	write(t, host, "nuevo.txt", "nuevo", t0)
	if _, res := run(t, h, c, Options{}); res.Failed() {
		t.Fatal(res.Errors)
	}
	got = tree(t, cliente)
	if got["proyecto/main.go"] != "package main // editado" || got["nuevo.txt"] != "nuevo" {
		t.Fatalf("cliente: %v", got)
	}
	if _, ok := got["enlace"]; ok {
		t.Error("al reflejar host->cliente, lo que el host no tiene (el enlace) se borra")
	}
}

func TestSFTPToSFTPKeepsModeAndReplacesExisting(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	write(t, a, "run.sh", "#!/bin/sh\necho nuevo\n", t0)
	os.Chmod(filepath.Join(a, "run.sh"), 0o750)
	write(t, b, "run.sh", "#!/bin/sh\necho viejo y distinto\n", t0.Add(-time.Hour))
	os.Chmod(filepath.Join(b, "run.sh"), 0o644)

	_, res := run(t, sftpFS(t, a), sftpFS(t, b), Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	if got := tree(t, b)["run.sh"]; got != "#!/bin/sh\necho nuevo\n" {
		t.Fatalf("debe reemplazar el existente: %q", got)
	}
	fi, _ := os.Stat(filepath.Join(b, "run.sh"))
	if fi.Mode().Perm() != 0o750 {
		t.Errorf("entre clientes se conservan los permisos: %v", fi.Mode().Perm())
	}
	if es, _ := os.ReadDir(b); len(es) != 1 {
		t.Errorf("no deben quedar temporales: %v", es)
	}
}

func TestHostDestinationDoesNotGetUnixModes(t *testing.T) {
	cli, host := t.TempDir(), t.TempDir()
	write(t, cli, "x.sh", "x", t0)
	os.Chmod(filepath.Join(cli, "x.sh"), 0o777)
	// host "estricto" (Windows): los permisos Unix no significan nada ahí
	if _, res := run(t, sftpFS(t, cli), local(t, host, true), Options{}); res.Failed() {
		t.Fatal(res.Errors)
	}
	fi, _ := os.Stat(filepath.Join(host, "x.sh"))
	if fi.Mode().Perm() == 0o777 {
		t.Error("no debe copiar 0777 a un host de nombres estrictos")
	}
}
