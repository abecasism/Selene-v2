package sshx

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"selene/internal/sshx/sshxtest"
)

type memStore struct {
	mu sync.Mutex
	hk map[int64]string
}

func (m *memStore) HostKey(id int64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hk[id], nil
}

func (m *memStore) SetHostKey(id int64, l string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.hk == nil {
		m.hk = map[int64]string{}
	}
	m.hk[id] = l
	return nil
}

func newMgr(t *testing.T) (*Manager, *memStore) {
	t.Helper()
	st := &memStore{}
	m, err := NewManager(t.TempDir(), st, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Shutdown)
	return m, st
}

func tgt(s *sshxtest.Server, id int64) Target {
	return Target{ClientID: id, Host: s.Host, Port: s.Port, User: "pi"}
}

func TestKeyCreatedPrivateAndStable(t *testing.T) {
	dir := t.TempDir()
	m1, err := NewManager(dir, &memStore{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer m1.Shutdown()
	fi, err := os.Stat(filepath.Join(dir, "id_ed25519"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("la clave privada debe ser 0600: %v %v", fi, err)
	}
	if !strings.HasPrefix(m1.PublicKey(), "ssh-ed25519 ") || !strings.HasSuffix(m1.PublicKey(), " selene@macgtw") {
		t.Fatalf("pública: %q", m1.PublicKey())
	}
	m2, err := NewManager(dir, &memStore{}, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Shutdown()
	if m1.PublicKey() != m2.PublicKey() {
		t.Fatal("la clave debe conservarse entre arranques")
	}
}

func TestHostKeyTOFU(t *testing.T) {
	srv := sshxtest.New(t, "")
	m, st := newMgr(t)
	srv.Authorize(t, m.PublicKey())

	// 1) primera vez: no se acepta en silencio
	_, err := m.Connect(context.Background(), tgt(srv, 1))
	var unk *UnknownHostKeyError
	if !errors.As(err, &unk) {
		t.Fatalf("esperaba UnknownHostKeyError, got %v", err)
	}
	want := ssh.FingerprintSHA256(srv.HostKey.PublicKey())
	if unk.Fingerprint != want {
		t.Fatalf("huella %s != %s", unk.Fingerprint, want)
	}
	if h, _ := st.HostKey(1); h != "" {
		t.Fatal("no debe fijar la clave sin confirmación")
	}

	// 2) una huella equivocada tampoco la fija
	bad := tgt(srv, 1)
	bad.Trust = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := m.Connect(context.Background(), bad); !errors.As(err, &unk) {
		t.Fatalf("huella equivocada: %v", err)
	}
	if h, _ := st.HostKey(1); h != "" {
		t.Fatal("una huella equivocada no debe fijar la clave")
	}

	// 3) confirmando la huella correcta conecta y la fija
	good := tgt(srv, 1)
	good.Trust = want
	c, err := m.Connect(context.Background(), good)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if h, _ := st.HostKey(1); h == "" {
		t.Fatal("debe fijar la clave tras confirmar")
	}

	// 4) en adelante conecta sin confirmación
	c, err = m.Connect(context.Background(), tgt(srv, 1))
	if err != nil {
		t.Fatalf("con clave fijada debe conectar: %v", err)
	}
	c.Close()
}

func TestHostKeyChangedIsRefused(t *testing.T) {
	srv := sshxtest.New(t, "")
	m, st := newMgr(t)
	srv.Authorize(t, m.PublicKey())
	good := tgt(srv, 1)
	good.Trust = ssh.FingerprintSHA256(srv.HostKey.PublicKey())
	c, err := m.Connect(context.Background(), good)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()

	// otro host con otra clave, mismo cliente
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(k)
	impostor := sshxtest.NewWithHostKey(t, "", other)
	impostor.Authorize(t, m.PublicKey())
	_, err = m.Connect(context.Background(), tgt(impostor, 1))
	var chg *HostKeyChangedError
	if !errors.As(err, &chg) {
		t.Fatalf("esperaba HostKeyChangedError, got %v", err)
	}
	if chg.Have != good.Trust || chg.Got != ssh.FingerprintSHA256(other.PublicKey()) {
		t.Fatalf("huellas: %+v", chg)
	}
	// ni siquiera con Trust se sobreescribe una clave ya fijada
	forced := tgt(impostor, 1)
	forced.Trust = chg.Got
	if _, err := m.Connect(context.Background(), forced); !errors.As(err, &chg) {
		t.Fatalf("Trust no debe pisar una clave fijada: %v", err)
	}
	if h, _ := st.HostKey(1); !strings.Contains(h, "ssh-ed25519") || ssh.FingerprintSHA256(mustParse(t, h)) != good.Trust {
		t.Fatal("la clave fijada debe seguir siendo la original")
	}
}

func mustParse(t *testing.T, line string) ssh.PublicKey {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAuthMethods(t *testing.T) {
	m, _ := newMgr(t)

	// sin clave autorizada ni contraseña: rechazo
	srv := sshxtest.New(t, "")
	tt := tgt(srv, 1)
	tt.Trust = ssh.FingerprintSHA256(srv.HostKey.PublicKey())
	if _, err := m.Connect(context.Background(), tt); !errors.Is(err, ErrAuth) {
		t.Fatalf("esperaba ErrAuth, got %v", err)
	}

	// contraseña correcta e incorrecta
	srv2 := sshxtest.New(t, "s3cret")
	t2 := tgt(srv2, 2)
	t2.Trust = ssh.FingerprintSHA256(srv2.HostKey.PublicKey())
	t2.Password = "mala"
	if _, err := m.Connect(context.Background(), t2); !errors.Is(err, ErrAuth) {
		t.Fatalf("contraseña mala: %v", err)
	}
	t2.Password = "s3cret"
	c, err := m.Connect(context.Background(), t2)
	if err != nil {
		t.Fatalf("contraseña buena: %v", err)
	}
	c.Close()

	// por clave de Selene
	srv.Authorize(t, m.PublicKey())
	if c, err := m.Connect(context.Background(), tt); err != nil {
		t.Fatalf("por clave: %v", err)
	} else {
		c.Close()
	}
}

func TestInvalidTargets(t *testing.T) {
	m, _ := newMgr(t)
	for name, tt := range map[string]Target{
		"usuario vacío":       {Host: "127.0.0.1", Port: 22},
		"usuario con espacio": {Host: "127.0.0.1", Port: 22, User: "a b"},
		"puerto 0":            {Host: "127.0.0.1", Port: 0, User: "x"},
		"puerto grande":       {Host: "127.0.0.1", Port: 70000, User: "x"},
	} {
		if _, err := m.Connect(context.Background(), tt); err == nil {
			t.Errorf("%s: debería fallar", name)
		}
	}
	if _, err := m.Connect(context.Background(), Target{ClientID: 1, Host: "127.0.0.1", Port: 1, User: "x"}); err == nil {
		t.Error("un puerto cerrado debe fallar")
	}
}

func connected(t *testing.T) (*Manager, *Conn, *sshxtest.Server) {
	t.Helper()
	srv := sshxtest.New(t, "")
	m, _ := newMgr(t)
	srv.Authorize(t, m.PublicKey())
	tt := tgt(srv, 1)
	tt.Trust = ssh.FingerprintSHA256(srv.HostKey.PublicKey())
	c, err := m.Connect(context.Background(), tt)
	if err != nil {
		t.Fatal(err)
	}
	return m, c, srv
}

func TestGetCloseAndReplace(t *testing.T) {
	m, c, srv := connected(t)
	if got, ok := m.Get(1); !ok || got != c {
		t.Fatal("Get debe devolver la conexión")
	}
	tt := tgt(srv, 1)
	c2, err := m.Connect(context.Background(), tt)
	if err != nil {
		t.Fatal(err)
	}
	if !c.closed.Load() {
		t.Fatal("reconectar debe cerrar la anterior")
	}
	if got, _ := m.Get(1); got != c2 {
		t.Fatal("Get debe devolver la nueva")
	}
	m.Close(1)
	if _, ok := m.Get(1); ok {
		t.Fatal("tras Close no debe haber conexión")
	}
}

func TestIdleReaper(t *testing.T) {
	m, c, _ := connected(t)
	clock := time.Now()
	m.now = func() time.Time { return clock }
	c.Touch()

	clock = clock.Add(30 * time.Second)
	m.reapOnce()
	if c.closed.Load() {
		t.Fatal("no debe cerrar una conexión con actividad reciente")
	}

	// en uso (terminal abierta): no se cierra aunque pase el tiempo
	release := c.Acquire()
	clock = clock.Add(10 * time.Minute)
	m.reapOnce()
	if c.closed.Load() {
		t.Fatal("no debe cerrar una conexión en uso")
	}

	release()
	release() // idempotente
	if c.busy.Load() != 0 {
		t.Fatalf("busy=%d", c.busy.Load())
	}
	clock = clock.Add(2 * time.Minute)
	m.reapOnce()
	if !c.closed.Load() {
		t.Fatal("inactiva y sin uso debe cerrarse")
	}
}

func TestSFTPAndShellOverConn(t *testing.T) {
	_, c, _ := connected(t)
	cl, err := c.SFTP()
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	p := filepath.Join(t.TempDir(), "x.txt")
	f, err := cl.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	f.Write([]byte("hola"))
	f.Close()
	b, _ := os.ReadFile(p)
	if string(b) != "hola" {
		t.Fatalf("contenido %q", b)
	}

	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatal(err)
	}
	in, _ := sess.StdinPipe()
	out, _ := sess.StdoutPipe()
	if err := sess.Shell(); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	n, _ := out.Read(buf)
	if !strings.Contains(string(buf[:n]), "bienvenido") {
		t.Fatalf("banner: %q", buf[:n])
	}
	in.Write([]byte("ping"))
	n, _ = io.ReadAtLeast(out, buf, 4)
	if !strings.Contains(string(buf[:n]), "eco:ping") {
		t.Fatalf("eco: %q", buf[:n])
	}
}

func TestPrefersEd25519HostKeyOnFirstContact(t *testing.T) {
	// El servidor ofrece ECDSA primero y ed25519 después: Selene debe elegir
	// ed25519, porque es el archivo contra el que se indica comparar la huella.
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecdsaSigner, _ := ssh.NewSignerFromKey(ek)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	edSigner, _ := ssh.NewSignerFromKey(k)
	srv := sshxtest.NewWithHostKeys(t, "", ecdsaSigner, edSigner)
	m, _ := newMgr(t)
	srv.Authorize(t, m.PublicKey())
	_, err := m.Connect(context.Background(), tgt(srv, 1))
	var unk *UnknownHostKeyError
	if !errors.As(err, &unk) {
		t.Fatal(err)
	}
	if unk.KeyType != ssh.KeyAlgoED25519 || unk.Fingerprint != ssh.FingerprintSHA256(edSigner.PublicKey()) {
		t.Fatalf("debe elegir ed25519, got %s %s", unk.KeyType, unk.Fingerprint)
	}

	// y si el servidor solo tiene ECDSA, cae a ECDSA
	only := sshxtest.NewWithHostKeys(t, "", ecdsaSigner)
	only.Authorize(t, m.PublicKey())
	_, err = m.Connect(context.Background(), tgt(only, 2))
	if !errors.As(err, &unk) || unk.KeyType != ssh.KeyAlgoECDSA256 {
		t.Fatalf("debe caer a ECDSA: %v %+v", err, unk)
	}
}

func TestHostKeyFile(t *testing.T) {
	for typ, want := range map[string]string{
		"ssh-ed25519":         "/etc/ssh/ssh_host_ed25519_key.pub",
		"ecdsa-sha2-nistp256": "/etc/ssh/ssh_host_ecdsa_key.pub",
		"ecdsa-sha2-nistp521": "/etc/ssh/ssh_host_ecdsa_key.pub",
		"ssh-rsa":             "/etc/ssh/ssh_host_rsa_key.pub",
		"rsa-sha2-512":        "/etc/ssh/ssh_host_rsa_key.pub",
		"algo-raro":           "/etc/ssh/ssh_host_*_key.pub",
	} {
		if got := HostKeyFile(typ); got != want {
			t.Errorf("%s: %s, esperaba %s", typ, got, want)
		}
	}
}

func TestIdleZeroMeansNeverReap(t *testing.T) {
	srv := sshxtest.New(t, "")
	st := &memStore{}
	m, err := NewManager(t.TempDir(), st, 0) // idle 0 = sin límite
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Shutdown)
	srv.Authorize(t, m.PublicKey())
	tt := tgt(srv, 1)
	tt.Trust = ssh.FingerprintSHA256(srv.HostKey.PublicKey())
	c, err := m.Connect(context.Background(), tt)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Now()
	m.now = func() time.Time { return clock }
	c.Touch()
	clock = clock.Add(1000 * time.Hour)
	m.reapOnce()
	if c.closed.Load() {
		t.Fatal("con idle=0 la conexión no debe cerrarse nunca por inactividad")
	}
}
