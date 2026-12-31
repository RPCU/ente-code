package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/RPCU/ente-code/internal/auth"
	"github.com/RPCU/ente-code/internal/codes"
	"github.com/RPCU/ente-code/internal/config"
)

type fakeAuth struct {
	id  auth.Identity
	err error
}

func (f fakeAuth) Login(w http.ResponseWriter, r *http.Request) error {
	http.Redirect(w, r, "https://idp.example/authorize", http.StatusFound)
	return nil
}

func (f fakeAuth) Callback(http.ResponseWriter, *http.Request) (auth.Identity, error) {
	return f.id, f.err
}

type fakeStore struct {
	byHash map[string][]codes.Code
	asked  []string
	err    error
}

func (f *fakeStore) Waiting(_ context.Context, hash string, _ time.Time) ([]codes.Code, error) {
	f.asked = append(f.asked, hash)
	return f.byHash[hash], f.err
}

var key = []byte("0123456789abcdef0123456789abcdef")

func newServer(t *testing.T, a Authenticator, s codes.Store) http.Handler {
	t.Helper()
	srv, err := New(config.Config{HashKey: key}, slog.New(slog.NewTextHandler(io.Discard, nil)), a, s)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestShowsOnlyTheSignedInEmailsCodes(t *testing.T) {
	mine, _ := codes.Hash("someone@example.org", key)
	theirs, _ := codes.Hash("other@example.org", key)
	store := &fakeStore{byHash: map[string][]codes.Code{
		mine:   {{Value: "123456", App: "photos", Expires: time.Now().Add(9 * time.Minute)}},
		theirs: {{Value: "999999", App: "photos", Expires: time.Now().Add(9 * time.Minute)}},
	}}
	// Ente lowercases and trims before hashing; so must we.
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: " Someone@Example.ORG "}}, store)
	rec := get(h, "/callback?code=x&state=y")
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, "123456") || strings.Contains(body, "999999") {
		t.Fatalf("status %d, body:\n%s", rec.Code, body)
	}
	if len(store.asked) != 1 || store.asked[0] != mine {
		t.Errorf("asked for %v", store.asked)
	}
}

func TestNotVerifiedNeverReadsCodes(t *testing.T) {
	store := &fakeStore{}
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1"}, err: auth.ErrNotVerified}, store)
	rec := get(h, "/callback")
	if rec.Code != http.StatusForbidden || len(store.asked) != 0 {
		t.Errorf("status %d, store asked %d times", rec.Code, len(store.asked))
	}
}

func TestFailedSignInNeverReadsCodes(t *testing.T) {
	store := &fakeStore{}
	h := newServer(t, fakeAuth{err: errors.New("state mismatch")}, store)
	rec := get(h, "/callback")
	if rec.Code != http.StatusBadRequest || len(store.asked) != 0 {
		t.Errorf("status %d, store asked %d times", rec.Code, len(store.asked))
	}
}

func TestNoCode(t *testing.T) {
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "someone@example.org"}}, &fakeStore{})
	if body := get(h, "/callback").Body.String(); !strings.Contains(body, "No code is waiting") {
		t.Errorf("body:\n%s", body)
	}
}

func TestDatabaseDown(t *testing.T) {
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "someone@example.org"}}, &fakeStore{err: errors.New("down")})
	if rec := get(h, "/callback"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status %d", rec.Code)
	}
}

func TestSecurityHeadersEverywhere(t *testing.T) {
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "someone@example.org"}}, &fakeStore{})
	for _, path := range []string{"/", "/login", "/callback", "/healthz", "/static/app.css", "/nope"} {
		rec := get(h, path)
		for k, want := range map[string]string{
			"Cache-Control":           "no-store",
			"Referrer-Policy":         "no-referrer",
			"X-Content-Type-Options":  "nosniff",
			"Content-Security-Policy": "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
		} {
			if got := rec.Header().Get(k); got != want {
				t.Errorf("%s: %s = %q", path, k, got)
			}
		}
	}
}

func TestOnlyGET(t *testing.T) {
	h := newServer(t, fakeAuth{}, &fakeStore{})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/callback", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST /callback: %d", rec.Code)
	}
}
