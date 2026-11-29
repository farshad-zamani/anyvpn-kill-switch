package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"anyvpn/internal/daemon"
)

type echo struct{ got []daemon.Request }

func (e *echo) Handle(r daemon.Request) daemon.Response {
	e.got = append(e.got, r)
	return daemon.Response{OK: true, Text: r.Cmd}
}

func do(h http.Handler, method, path, body string, header map[string]string) (int, string) {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Host = "127.0.0.1:47800"
	for k, v := range header {
		if k == "Host" {
			r.Host = v
		} else {
			r.Header.Set(k, v)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	out, _ := io.ReadAll(w.Result().Body)
	return w.Code, string(out)
}

func TestTheWindowNeedsACodeThenAToken(t *testing.T) {
	backend := &echo{}
	s := New(backend)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	h := s.Web(47800)
	json := map[string]string{"Content-Type": "application/json"}
	command := `{"cmd":"stop"}`

	if code, body := do(h, "GET", "/", "", nil); code != 200 || !strings.Contains(body, "AnyVPN Kill Switch") {
		t.Fatal(code)
	}
	for _, header := range []map[string]string{json, {"Content-Type": "application/json", "Authorization": "Bearer wrong"}} {
		if code, _ := do(h, "POST", "/api/command", command, header); code != 401 {
			t.Fatal(code)
		}
	}
	if code, _ := do(h, "POST", "/api/login", `{"code":"guess"}`, json); code != 403 {
		t.Fatal(code)
	}
	c := s.Code()
	code, body := do(h, "POST", "/api/login", `{"code":"`+c+`"}`, json)
	if code != 200 || !strings.Contains(body, s.token) {
		t.Fatal(code, body)
	}
	if code, _ := do(h, "POST", "/api/login", `{"code":"`+c+`"}`, json); code != 403 {
		t.Fatal("a code worked twice")
	}
	late := s.Code()
	now = now.Add(codeLife + time.Second)
	if code, _ := do(h, "POST", "/api/login", `{"code":"`+late+`"}`, json); code != 403 {
		t.Fatal("an old code worked")
	}
	auth := map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + s.token}
	if code, body := do(h, "POST", "/api/command", command, auth); code != 200 || !strings.Contains(body, `"text":"stop"`) {
		t.Fatal(code, body)
	}
	if code, body := do(h, "GET", "/api/countries", "", auth); code != 200 || !strings.Contains(body, `"code":"DE"`) {
		t.Fatal(code)
	}
	if len(backend.got) != 1 {
		t.Fatal(backend.got)
	}
}

func TestOtherSitesCannotReachIt(t *testing.T) {
	backend := &echo{}
	s := New(backend)
	h := s.Web(47800)
	good := map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + s.token}
	with := func(k, v string) map[string]string {
		m := map[string]string{k: v}
		for key, value := range good {
			if key != k {
				m[key] = value
			}
		}
		return m
	}
	for name, header := range map[string]map[string]string{
		"a DNS name pointing here": with("Host", "attacker.example:47800"),
		"another port":             with("Host", "127.0.0.1:80"),
		"another origin":           with("Origin", "https://attacker.example"),
		"a plain form":             with("Content-Type", "text/plain"),
	} {
		if code, _ := do(h, "POST", "/api/command", `{"cmd":"stop"}`, header); code < 400 {
			t.Fatal(name, code)
		}
	}
	if len(backend.got) != 0 {
		t.Fatal("a command got through")
	}
	if code, _ := do(h, "POST", "/api/command", `{"cmd":"ping"}`, with("Origin", "http://127.0.0.1:47800")); code != 200 {
		t.Fatal(code)
	}
	// the code can only be asked for on the control channel
	if code, _ := do(h, "POST", "/api/code", "{}", good); code == 200 {
		t.Fatal("the page hands out codes")
	}
	if code, body := do(s.Control(), "POST", "/api/code", "{}", nil); code != 200 || !strings.Contains(body, `"code"`) {
		t.Fatal(code, body)
	}
}
