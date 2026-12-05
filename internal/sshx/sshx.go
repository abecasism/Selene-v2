// Package sshx gestiona las conexiones SSH de Selene hacia los clientes: clave
// propia, verificación de la clave del host con confirmación explícita
// (TOFU), y una conexión compartida por cliente (terminal y SFTP) que se cierra
// por inactividad.
package sshx

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// Store persiste la clave del host fijada para cada cliente.
type Store interface {
	HostKey(clientID int64) (string, error)
	SetHostKey(clientID int64, line string) error
}

var ErrAuth = errors.New("autenticación rechazada por el cliente")

// UnknownHostKeyError: el cliente nunca se conectó antes. Hay que mostrar la
// huella y pedir confirmación; nunca se acepta en silencio.
type UnknownHostKeyError struct{ Fingerprint, KeyType string }

func (e *UnknownHostKeyError) Error() string {
	return "clave de host desconocida " + e.Fingerprint
}

// HostKeyChangedError: la clave fijada no coincide con la que presenta el host.
type HostKeyChangedError struct{ Have, Got string }

func (e *HostKeyChangedError) Error() string {
	return fmt.Sprintf("la clave del host cambió (fijada %s, recibida %s)", e.Have, e.Got)
}

type Manager struct {
	signer ssh.Signer
	pub    string
	store  Store
	idle   time.Duration
	now    func() time.Time

	mu    sync.Mutex
	conns map[int64]*Conn
	stop  chan struct{}
}

// NewManager carga o crea la clave de Selene en dir y arranca el reaper de
// conexiones inactivas.
func NewManager(dir string, st Store, idle time.Duration) (*Manager, error) {
	signer, pub, err := loadOrCreateKey(dir)
	if err != nil {
		return nil, err
	}
	m := &Manager{signer: signer, pub: pub, store: st, idle: idle, now: time.Now,
		conns: map[int64]*Conn{}, stop: make(chan struct{})}
	go m.reap()
	return m, nil
}

// PublicKey es la línea authorized_keys que debe instalarse en el cliente.
func (m *Manager) PublicKey() string { return m.pub }

func (m *Manager) Shutdown() {
	close(m.stop)
	m.mu.Lock()
	cs := make([]*Conn, 0, len(m.conns))
	for _, c := range m.conns {
		cs = append(cs, c)
	}
	m.mu.Unlock()
	for _, c := range cs {
		c.Close()
	}
}

func loadOrCreateKey(dir string) (ssh.Signer, string, error) {
	priv, pubf := filepath.Join(dir, "id_ed25519"), filepath.Join(dir, "id_ed25519.pub")
	if b, err := os.ReadFile(priv); err == nil {
		s, err := ssh.ParsePrivateKey(b)
		if err != nil {
			return nil, "", fmt.Errorf("clave SSH de Selene ilegible: %w", err)
		}
		return s, pubLine(s), nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", err
	}
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", err
	}
	blk, err := ssh.MarshalPrivateKey(k, "selene@macgtw")
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(priv, pem.EncodeToMemory(blk), 0o600); err != nil {
		return nil, "", err
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		return nil, "", err
	}
	line := pubLine(s)
	if err := os.WriteFile(pubf, []byte(line+"\n"), 0o644); err != nil {
		return nil, "", err
	}
	return s, line, nil
}

func pubLine(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))) + " selene@macgtw"
}

// HostKeyFile devuelve el archivo del host cuya huella debe compararse con la
// mostrada para un tipo de clave (el que informa UnknownHostKeyError.KeyType).
func HostKeyFile(keyType string) string {
	switch {
	case keyType == ssh.KeyAlgoED25519:
		return "/etc/ssh/ssh_host_ed25519_key.pub"
	case strings.HasPrefix(keyType, "ecdsa-sha2-"):
		return "/etc/ssh/ssh_host_ecdsa_key.pub"
	case keyType == ssh.KeyAlgoRSA || strings.HasPrefix(keyType, "rsa-sha2-"):
		return "/etc/ssh/ssh_host_rsa_key.pub"
	}
	return "/etc/ssh/ssh_host_*_key.pub"
}

// Target describe a dónde y cómo conectar. Host debe ser la IP de un cliente
// registrado: quien llama es responsable de no aceptarla del usuario.
type Target struct {
	ClientID int64
	Host     string
	Port     int
	User     string
	Password string // opcional; solo se usa para autenticar y se descarta
	// Trust es la huella (SHA256:...) que la persona confirmó para un host sin
	// clave fijada todavía.
	Trust string
}

func hostKeyAlgs(stored ssh.PublicKey) []string {
	if stored.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{stored.Type()}
}

// Connect abre (o reemplaza) la conexión del cliente.
func (m *Manager) Connect(ctx context.Context, t Target) (*Conn, error) {
	if t.User == "" || strings.ContainsAny(t.User, " \t\r\n\x00") {
		return nil, errors.New("usuario inválido")
	}
	if t.Port < 1 || t.Port > 65535 {
		return nil, errors.New("puerto inválido")
	}
	var hkErr error
	cfg := &ssh.ClientConfig{
		User:    t.User,
		Timeout: 10 * time.Second,
		Auth:    []ssh.AuthMethod{ssh.PublicKeys(m.signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			stored, err := m.store.HostKey(t.ClientID)
			if err != nil {
				hkErr = err
				return err
			}
			got := ssh.FingerprintSHA256(key)
			if stored == "" {
				if t.Trust != "" && t.Trust == got {
					line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
					if err := m.store.SetHostKey(t.ClientID, line); err != nil {
						hkErr = err
						return err
					}
					return nil
				}
				hkErr = &UnknownHostKeyError{Fingerprint: got, KeyType: key.Type()}
				return hkErr
			}
			sk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(stored))
			if err != nil {
				hkErr = fmt.Errorf("clave fijada ilegible: %w", err)
				return hkErr
			}
			if !bytes.Equal(sk.Marshal(), key.Marshal()) {
				hkErr = &HostKeyChangedError{Have: ssh.FingerprintSHA256(sk), Got: got}
				return hkErr
			}
			return nil
		},
	}
	if t.Password != "" {
		cfg.Auth = append(cfg.Auth, ssh.Password(t.Password))
	}
	// Primer contacto: se prefiere ed25519 para que la huella que se muestra sea
	// la del archivo que la mayoría de los hosts tiene y que la persona debe
	// comparar (ver HostKeyFile). El orden del cliente manda en la negociación.
	cfg.HostKeyAlgorithms = []string{
		ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256,
	}
	// Con una clave ya fijada se negocia solo su algoritmo: si el servidor
	// ofrece otra clave de otro tipo, no debe tomarse por un cambio de host.
	if stored, err := m.store.HostKey(t.ClientID); err == nil && stored != "" {
		if sk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(stored)); err == nil {
			cfg.HostKeyAlgorithms = hostKeyAlgs(sk)
		}
	}

	addr := net.JoinHostPort(t.Host, strconv.Itoa(t.Port))
	d := net.Dialer{Timeout: 10 * time.Second}
	nc, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("no se pudo alcanzar %s: %w", addr, err)
	}
	nc.SetDeadline(m.now().Add(20 * time.Second)) // el handshake no puede colgarse
	sc, chans, reqs, err := ssh.NewClientConn(nc, addr, cfg)
	if err != nil {
		nc.Close()
		if hkErr != nil {
			return nil, hkErr
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, ErrAuth
		}
		return nil, err
	}
	nc.SetDeadline(time.Time{})

	c := &Conn{cl: ssh.NewClient(sc, chans, reqs), m: m, ClientID: t.ClientID, User: t.User, Addr: addr,
		Since: m.now(), done: make(chan struct{})}
	c.last.Store(m.now().UnixNano())

	m.mu.Lock()
	old := m.conns[t.ClientID]
	m.conns[t.ClientID] = c
	m.mu.Unlock()
	if old != nil {
		old.Close()
	}
	go c.watch()
	return c, nil
}

// Get devuelve la conexión viva del cliente, si hay.
func (m *Manager) Get(clientID int64) (*Conn, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.conns[clientID]
	if !ok || c.closed.Load() {
		return nil, false
	}
	return c, true
}

func (m *Manager) Close(clientID int64) {
	if c, ok := m.Get(clientID); ok {
		c.Close()
	}
}

func (m *Manager) reap() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-m.stop:
			return
		case <-t.C:
			m.reapOnce()
		}
	}
}

// reapOnce cierra las conexiones sin uso en curso e inactivas más de idle.
func (m *Manager) reapOnce() {
	if m.idle <= 0 {
		return // sin límite: la conexión vive hasta que se cierre o se caiga
	}
	m.mu.Lock()
	var idle []*Conn
	for _, c := range m.conns {
		if c.busy.Load() == 0 && m.now().Sub(time.Unix(0, c.last.Load())) > m.idle {
			idle = append(idle, c)
		}
	}
	m.mu.Unlock()
	for _, c := range idle {
		c.Close()
	}
}

// Conn es una conexión SSH autenticada hacia un cliente.
type Conn struct {
	cl       *ssh.Client
	m        *Manager
	ClientID int64
	User     string
	Addr     string
	Since    time.Time

	last   atomic.Int64 // última actividad, UnixNano
	busy   atomic.Int32 // usos en curso (terminales abiertas)
	closed atomic.Bool
	done   chan struct{}
}

// Touch registra actividad (evita el cierre por inactividad).
func (c *Conn) Touch() { c.last.Store(c.m.now().UnixNano()) }

// Acquire marca la conexión en uso hasta llamar a la función devuelta.
func (c *Conn) Acquire() (release func()) {
	c.busy.Add(1)
	c.Touch()
	var once sync.Once
	return func() { once.Do(func() { c.busy.Add(-1); c.Touch() }) }
}

func (c *Conn) NewSession() (*ssh.Session, error) {
	c.Touch()
	return c.cl.NewSession()
}

// SFTP abre un cliente SFTP nuevo sobre la conexión; quien llama lo cierra.
func (c *Conn) SFTP() (*sftp.Client, error) {
	c.Touch()
	return sftp.NewClient(c.cl)
}

func (c *Conn) Close() {
	if !c.closed.CompareAndSwap(false, true) {
		return
	}
	close(c.done)
	c.cl.Close()
	c.m.mu.Lock()
	if c.m.conns[c.ClientID] == c {
		delete(c.m.conns, c.ClientID)
	}
	c.m.mu.Unlock()
}

// watch envía keepalives y detecta la caída de la conexión.
func (c *Conn) watch() {
	gone := make(chan struct{})
	go func() { c.cl.Wait(); close(gone) }()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-gone:
			c.Close()
			return
		case <-c.done:
			return
		case <-t.C:
			if _, _, err := c.cl.SendRequest("keepalive@openssh.com", true, nil); err != nil {
				c.Close()
				return
			}
		}
	}
}
