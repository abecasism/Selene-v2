package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/argon2"

	"selene/internal/store"
)

const (
	sessionCookie  = "selene_session"
	sessionTTL     = 12 * time.Hour
	settingHash    = "admin_password_hash"
	settingKey     = "session_key"
	MinPasswordLen = 12
)

var b64 = base64.RawURLEncoding

// ---- contraseña ----

const (
	argonTime    = 2
	argonMemKiB  = 64 * 1024
	argonThreads = 1
	argonKeyLen  = 32
)

func hashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("argon2id$%d$%d$%d$%s$%s", argonTime, argonMemKiB, argonThreads, b64.EncodeToString(salt), b64.EncodeToString(key)), nil
}

func checkPassword(enc, pw string) bool {
	f := strings.Split(enc, "$")
	if len(f) != 6 || f[0] != "argon2id" {
		return false
	}
	var t, m uint32
	var p uint8
	if _, err := fmt.Sscanf(f[1]+" "+f[2]+" "+f[3], "%d %d %d", &t, &m, &p); err != nil {
		return false
	}
	salt, err1 := b64.DecodeString(f[4])
	want, err2 := b64.DecodeString(f[5])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// SetPassword guarda la contraseña de administración (y crea la clave de
// sesión si no existe). Cambiarla invalida las sesiones abiertas.
func SetPassword(st *store.Store, pw string) error {
	if len([]rune(pw)) < MinPasswordLen {
		return fmt.Errorf("la contraseña debe tener al menos %d caracteres", MinPasswordLen)
	}
	h, err := hashPassword(pw)
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if err := st.SetSetting(settingHash, h); err != nil {
		return err
	}
	// Una clave nueva en cada cambio de contraseña cierra todas las sesiones.
	return st.SetSetting(settingKey, hex.EncodeToString(key))
}

// ---- sesiones ----

type session struct {
	Exp  int64  `json:"e"`
	CSRF string `json:"c"`
}

func (s *Server) sessionKey() ([]byte, error) {
	v, ok, err := s.st.Setting(settingKey)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("sin clave de sesión: falta configurar la contraseña")
	}
	return hex.DecodeString(v)
}

func sign(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// autoSessionTTL: sin login la sesión solo existe para llevar el token CSRF,
// así que dura más para no molestar con tokens vencidos.
const autoSessionTTL = 30 * 24 * time.Hour

func (s *Server) startSession(w http.ResponseWriter) error {
	_, err := s.issueSession(w, sessionTTL)
	return err
}

// issueSession crea una sesión nueva, la entrega en una cookie y la devuelve.
func (s *Server) issueSession(w http.ResponseWriter, ttl time.Duration) (session, error) {
	key, err := s.sessionKey()
	if err != nil {
		return session{}, err
	}
	tok := make([]byte, 24)
	if _, err := rand.Read(tok); err != nil {
		return session{}, err
	}
	ss := session{Exp: s.now().Add(ttl).Unix(), CSRF: b64.EncodeToString(tok)}
	payload, _ := json.Marshal(ss)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: b64.EncodeToString(payload) + "." + b64.EncodeToString(sign(key, payload)),
		Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: !s.insecure, SameSite: http.SameSiteStrictMode,
	})
	return ss, nil
}

// EnsureSessionKey crea la clave de firma de sesiones si no existe. Con el
// login desactivado nadie ejecuta set-password, así que hay que garantizarla.
func EnsureSessionKey(st *store.Store) error {
	if _, ok, err := st.Setting(settingKey); err != nil || ok {
		return err
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	return st.SetSetting(settingKey, hex.EncodeToString(key))
}

// hostGuard (solo con el login desactivado) acepta únicamente peticiones cuyo
// Host sea una IP, "localhost" o un nombre listado en web.allowed_hosts. Sin
// contraseña, DNS rebinding permitiría a una página web cualquiera, desde tu
// navegador, operar la UI: su Host sería el del atacante, no una IP.
func (s *Server) hostGuard(next http.Handler) http.Handler {
	allowed := map[string]bool{"localhost": true}
	for _, h := range s.cfg.Web.AllowedHosts {
		allowed[strings.ToLower(strings.TrimSpace(h))] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.Trim(strings.ToLower(host), "[]")
		if net.ParseIP(host) == nil && !allowed[host] {
			http.Error(w, "Host no permitido: con la autenticación desactivada solo se atiende por IP (o por los nombres de web.allowed_hosts).", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) endSession(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: !s.insecure, SameSite: http.SameSiteStrictMode})
}

func (s *Server) readSession(r *http.Request) (session, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, false
	}
	pl, sg, ok := strings.Cut(c.Value, ".")
	if !ok {
		return session{}, false
	}
	payload, err1 := b64.DecodeString(pl)
	sig, err2 := b64.DecodeString(sg)
	key, err3 := s.sessionKey()
	if err1 != nil || err2 != nil || err3 != nil {
		return session{}, false
	}
	if !hmac.Equal(sig, sign(key, payload)) {
		return session{}, false
	}
	var ss session
	if json.Unmarshal(payload, &ss) != nil || s.now().Unix() > ss.Exp || ss.CSRF == "" {
		return session{}, false
	}
	return ss, true
}

// ---- límite de intentos de login ----

type limiter struct {
	mu    sync.Mutex
	fails map[string]*failState
}

type failState struct {
	n     int
	first time.Time
	until time.Time
}

const (
	maxFails   = 5
	failWindow = 10 * time.Minute
	lockFor    = 5 * time.Minute
)

func newLimiter() *limiter { return &limiter{fails: map[string]*failState{}} }

func (l *limiter) blocked(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fails[ip]
	return f != nil && now.Before(f.until)
}

func (l *limiter) fail(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	f := l.fails[ip]
	if f == nil || now.Sub(f.first) > failWindow {
		f = &failState{first: now}
		l.fails[ip] = f
	}
	f.n++
	if f.n >= maxFails {
		f.until = now.Add(lockFor)
	}
}

func (l *limiter) ok(ip string) {
	l.mu.Lock()
	delete(l.fails, ip)
	l.mu.Unlock()
}

func remoteIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// ---- middleware ----

type ctxKey struct{}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// Sin scripts ni estilos inline: solo recursos propios.
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		// No usar "no-referrer": con esa política los navegadores envían
		// "Origin: null" en los POST de formularios, incluso al mismo sitio, y la
		// comprobación anti-CSRF (que con razón rechaza "null") bloquearía el
		// login. "same-origin" mantiene la privacidad hacia otros sitios.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// sameOrigin rechaza peticiones que cambian estado y vienen de otro origen.
func sameOrigin(r *http.Request) bool {
	if sfs := r.Header.Get("Sec-Fetch-Site"); sfs != "" && sfs != "same-origin" && sfs != "none" {
		return false
	}
	if o := r.Header.Get("Origin"); o != "" {
		return strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://") == r.Host
	}
	return true
}

// require exige sesión válida y, en métodos que cambian estado, el token CSRF.
func (s *Server) require(next http.HandlerFunc) http.HandlerFunc { return s.guard(next, true) }

// guard exige sesión válida y mismo origen. Con checkCSRF=false el handler debe
// validar el token por su cuenta: solo para subidas multipart, donde leer el
// formulario completo antes de validar obligaría a bufferizar el archivo.
func (s *Server) guard(next http.HandlerFunc, checkCSRF bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ss, ok := s.readSession(r)
		if !ok && s.authOff {
			// Sin login: la sesión se crea sola. Sigue haciendo falta el token CSRF,
			// que solo conoce quien recibió esta cookie.
			var err error
			if ss, err = s.issueSession(w, autoSessionTTL); err != nil {
				http.Error(w, "error interno", http.StatusInternalServerError)
				return
			}
			ok = true
		}
		if !ok {
			if r.Header.Get("HX-Request") != "" {
				w.Header().Set("HX-Redirect", "/login")
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !sameOrigin(r) {
				http.Error(w, "solicitud rechazada (origen)", http.StatusForbidden)
				return
			}
			if checkCSRF {
				tok := r.Header.Get("X-CSRF-Token")
				if tok == "" {
					tok = r.PostFormValue("csrf")
				}
				if subtle.ConstantTimeCompare([]byte(tok), []byte(ss.CSRF)) != 1 {
					http.Error(w, "solicitud rechazada (CSRF)", http.StatusForbidden)
					return
				}
			}
		}
		next(w, r.WithContext(withSession(r.Context(), ss)))
	}
}
