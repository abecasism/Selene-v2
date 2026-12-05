package web

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"selene/internal/store"
)

func TestClearClientEvents(t *testing.T) {
	e := newEnv(t)
	e.login()
	a := e.client("aa:bb:cc:00:00:01", "192.168.128.10", "a")
	b := e.client("aa:bb:cc:00:00:02", "192.168.128.11", "b")
	for _, id := range []int64{a, a, b} {
		err := e.st.AddEvent(store.Event{TS: time.Now(), ClientID: id, SrcIP: "192.168.128.10",
			Source: "dns", Domain: "x" + time.Now().String() + ".test", Allowed: true, Level: "default"})
		if err != nil {
			t.Fatal(err)
		}
	}
	count := func(id int64) int {
		evs, err := e.st.ListEvents(store.EventFilter{ClientID: id, Limit: 100})
		if err != nil {
			t.Fatal(err)
		}
		return len(evs)
	}
	if count(a) != 2 || count(b) != 1 {
		t.Fatalf("preparación: a=%d b=%d", count(a), count(b))
	}

	if pg := e.do("GET", "/clients/"+itoa(a), nil, nil); !strings.Contains(pg.Body.String(), `action="/clients/`+itoa(a)+`/events/clear"`) {
		t.Error("la ficha no muestra el botón de borrar historial")
	}
	// Sin token CSRF se rechaza y no borra nada.
	if w := e.do("POST", "/clients/"+itoa(a)+"/events/clear", url.Values{}, nil); w.Code == http.StatusSeeOther || count(a) != 2 {
		t.Fatalf("sin CSRF: %d, eventos=%d", w.Code, count(a))
	}
	if w := e.post("/clients/999/events/clear", nil); w.Code != 404 {
		t.Errorf("cliente inexistente: %d", w.Code)
	}
	w := e.post("/clients/"+itoa(a)+"/events/clear", nil)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/clients/"+itoa(a) {
		t.Fatalf("borrar: %d %s", w.Code, w.Header().Get("Location"))
	}
	if count(a) != 0 || count(b) != 1 {
		t.Errorf("tras borrar: a=%d b=%d (b debe conservar 1)", count(a), count(b))
	}
}
