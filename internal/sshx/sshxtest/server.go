// Package sshxtest levanta un servidor SSH en proceso para tests: autentica
// por clave o contraseña, atiende SFTP y ofrece un "shell" de eco con pty.
package sshxtest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type Server struct {
	Addr     string // 127.0.0.1:puerto
	Host     string
	Port     int
	HostKey  ssh.Signer
	Password string
	// AllowedKeys: claves públicas aceptadas (authorized_keys).
	mu          sync.Mutex
	allowed     []ssh.PublicKey
	conns       []net.Conn
	ln          net.Listener
	LastWinsize [2]uint32 // cols, rows del último window-change o pty-req
}

// New arranca el servidor. password "" desactiva la autenticación por contraseña.
func New(t *testing.T, password string) *Server {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromKey(k)
	return NewWithHostKey(t, password, hk)
}

func NewWithHostKey(t *testing.T, password string, hk ssh.Signer) *Server {
	t.Helper()
	return NewWithHostKeys(t, password, hk)
}

// NewWithHostKeys ofrece varias claves de host (la primera es HostKey).
func NewWithHostKeys(t *testing.T, password string, keys ...ssh.Signer) *Server {
	t.Helper()
	hk := keys[0]
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{HostKey: hk, Password: password, ln: ln}
	s.Addr = ln.Addr().String()
	host, port, _ := net.SplitHostPort(s.Addr)
	s.Host = host
	s.Port = atoi(port)
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			for _, a := range s.allowed {
				if string(a.Marshal()) == string(key.Marshal()) {
					return nil, nil
				}
			}
			return nil, io.ErrUnexpectedEOF
		},
	}
	if password != "" {
		cfg.PasswordCallback = func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if string(pw) == password {
				return nil, nil
			}
			return nil, io.ErrUnexpectedEOF
		}
	}
	for _, k := range keys {
		cfg.AddHostKey(k)
	}
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(nc, cfg)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return s
}

// Authorize acepta la clave pública (línea authorized_keys).
func (s *Server) Authorize(t *testing.T, line string) {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.allowed = append(s.allowed, k)
	s.mu.Unlock()
}

// DropConnections corta de golpe todas las conexiones abiertas (como una VM
// que se apaga o una red que cae), sin cerrar ninguna sesión con ordenar.
func (s *Server) DropConnections() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.conns {
		c.Close()
	}
	s.conns = nil
}

func (s *Server) serve(nc net.Conn, cfg *ssh.ServerConfig) {
	s.mu.Lock()
	s.conns = append(s.conns, nc)
	s.mu.Unlock()
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		nc.Close()
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			nch.Reject(ssh.UnknownChannelType, "no")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go s.session(ch, creqs)
	}
}

func (s *Server) session(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for r := range reqs {
		switch r.Type {
		case "pty-req":
			// payload: string term, uint32 cols, uint32 rows, ...
			n := binary.BigEndian.Uint32(r.Payload)
			off := 4 + int(n)
			s.setSize(binary.BigEndian.Uint32(r.Payload[off:]), binary.BigEndian.Uint32(r.Payload[off+4:]))
			r.Reply(true, nil)
		case "window-change":
			s.setSize(binary.BigEndian.Uint32(r.Payload), binary.BigEndian.Uint32(r.Payload[4:]))
		case "shell":
			r.Reply(true, nil)
			// shell de eco: devuelve lo recibido con prefijo; "exit\r" termina.
			go func() {
				ch.Write([]byte("bienvenido\r\n"))
				buf := make([]byte, 1024)
				muted := false
				for {
					n, err := ch.Read(buf)
					if err != nil {
						return
					}
					in := string(buf[:n])
					if muted {
						continue // como un prompt de contraseña: recibe teclas y no imprime nada
					}
					if strings.HasPrefix(in, "llenar") {
						// llena la pantalla: para comprobar visualmente el diseño del terminal
						for i := 1; i <= 120; i++ {
							ch.Write([]byte("línea " + strconv.Itoa(i) + " de salida de prueba para llenar la pantalla del terminal\r\n"))
						}
						continue
					}
					if strings.HasPrefix(in, "mudo") {
						muted = true
						continue
					}
					if strings.HasPrefix(in, "exit") {
						ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
						ch.Close()
						return
					}
					if strings.HasPrefix(in, "ticker") {
						// salida sin entrada: simula un programa que imprime mientras no se teclea
						go func() {
							for i := 0; i < 15; i++ {
								time.Sleep(100 * time.Millisecond)
								ch.Write([]byte("tick\r\n"))
							}
						}()
						continue
					}
					ch.Write([]byte("eco:" + in))
				}
			}()
		case "subsystem":
			if len(r.Payload) >= 8 && string(r.Payload[4:]) == "sftp" {
				r.Reply(true, nil)
				srv, err := sftp.NewServer(ch)
				if err != nil {
					return
				}
				srv.Serve()
				return
			}
			r.Reply(false, nil)
		default:
			r.Reply(false, nil)
		}
	}
}

func (s *Server) setSize(cols, rows uint32) {
	s.mu.Lock()
	s.LastWinsize = [2]uint32{cols, rows}
	s.mu.Unlock()
}

// Size devuelve el último tamaño de ventana recibido (cols, rows).
func (s *Server) Size() (uint32, uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.LastWinsize[0], s.LastWinsize[1]
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
