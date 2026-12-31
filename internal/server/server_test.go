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
	id      auth.Identity
	err     error
	gotNext *string
	gotPick *bool
}

func (f fakeAuth) Login(w http.ResponseWriter, r *http.Request, next string, selectAccount bool) error {
	if f.gotPick != nil {
		*f.gotPick = selectAccount
	}
	if f.gotNext != nil {
		*f.gotNext = next
	}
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
	srv, err := New(config.Config{HashKey: key, EnteWebURL: "https://photos.example"}, slog.New(slog.NewTextHandler(io.Discard, nil)), a, s)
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

// tok is a valid trip token (?s=), as the web app makes them.
const tok = "Zq3-xP9_aB7cD2eF4gH6"

func TestLoginKeepsOnlyKnownHandoffs(t *testing.T) {
	for query, want := range map[string]string{
		"":                                    "",
		"?next=signup&s=" + tok:               "signup:" + tok,
		"?next=verify&s=" + tok:               "verify:" + tok,
		"?next=login&s=" + tok:                "login:" + tok,
		"?next=switch&s=" + tok:               "switch:" + tok,
		"?next=signup":                        "", // no token, no hand-off
		"?next=signup&s=short":                "",
		"?next=signup&s=" + tok + ":x":        "",
		"?next=signup&s=" + tok + "%2Fx":      "",
		"?next=https://evil.example&s=" + tok: "",
		"?next=//evil.example&s=" + tok:       "",
		"?next=SIGNUP&s=" + tok:               "",
		"?next=signup&next=evil&s=" + tok:     "signup:" + tok,
	} {
		var got string
		h := newServer(t, fakeAuth{gotNext: &got}, &fakeStore{})
		get(h, "/login"+query)
		if got != want {
			t.Errorf("/login%s: next %q, want %q", query, got, want)
		}
	}
}

func TestSignupHandoffSendsTheVerifiedEmailOnly(t *testing.T) {
	store := &fakeStore{}
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: " Someone@Example.ORG ", Next: "signup:" + tok}}, store)
	rec := get(h, "/callback?state=s&code=c")
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "https://photos.example/signup#rpcu-email=someone%40example.org&rpcu-s="+tok {
		t.Fatalf("Location %q", loc)
	}
	if len(store.asked) != 0 {
		t.Fatal("the signup hand-off must not read codes")
	}
}

func TestVerifyHandoffSendsTheNewestPhotosCode(t *testing.T) {
	hash, _ := codes.Hash("someone@example.org", key)
	store := &fakeStore{byHash: map[string][]codes.Code{hash: {
		{Value: "111111", App: "auth", Expires: time.Now().Add(5 * time.Minute)},
		{Value: "222222", App: "photos", Expires: time.Now().Add(5 * time.Minute)},
		{Value: "333333", App: "photos", Expires: time.Now().Add(5 * time.Minute)},
	}}}
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "someone@example.org", Next: "verify:" + tok}}, store)
	rec := get(h, "/callback?state=s&code=c")
	if loc := rec.Header().
		Get("Location"); rec.Code != http.StatusSeeOther ||
		loc != "https://photos.example/verify#rpcu-code=222222&rpcu-email=someone%40example.org&rpcu-s="+tok {
		t.Fatalf("status %d Location %q", rec.Code, loc)
	}
}

func TestVerifyHandoffWithoutCodeShowsThePage(t *testing.T) {
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "someone@example.org", Next: "verify:" + tok}}, &fakeStore{})
	rec := get(h, "/callback?state=s&code=c")
	if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" || !strings.Contains(rec.Body.String(), "No code is waiting") {
		t.Fatalf("status %d Location %q", rec.Code, rec.Header().Get("Location"))
	}
}

func TestHandoffNeverForUnverifiedEmails(t *testing.T) {
	for _, next := range []string{"login", "switch", "signup", "verify"} {
		store := &fakeStore{}
		h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "x@example.org", Next: next + ":" + tok}, err: auth.ErrNotVerified}, store)
		rec := get(h, "/callback?state=s&code=c")
		if rec.Code != http.StatusForbidden || rec.Header().Get("Location") != "" || len(store.asked) != 0 {
			t.Fatalf("%s: status %d Location %q", next, rec.Code, rec.Header().Get("Location"))
		}
	}
}

func TestLoginHandoffSendsTheVerifiedEmailOnly(t *testing.T) {
	store := &fakeStore{}
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "Someone@Example.org", Next: "login:" + tok}}, store)
	rec := get(h, "/callback?state=s&code=c")
	if loc := rec.Header().
		Get("Location"); rec.Code != http.StatusSeeOther ||
		loc != "https://photos.example/login#rpcu-email=someone%40example.org&rpcu-s="+tok {
		t.Fatalf("status %d Location %q", rec.Code, loc)
	}
	if len(store.asked) != 0 {
		t.Fatal("the login hand-off must not read codes")
	}
}

func TestOnlySwitchAsksToPickAnAccount(t *testing.T) {
	for _, next := range []string{"", "login", "signup", "verify", "switch"} {
		var pick bool
		h := newServer(t, fakeAuth{gotPick: &pick}, &fakeStore{})
		get(h, "/login?next="+next+"&s="+tok)
		if pick != (next == "switch") {
			t.Errorf("next=%q: select_account %v", next, pick)
		}
	}
}

func TestSwitchHandoffReturnsToLogin(t *testing.T) {
	h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u2", Email: "other@example.org", Next: "switch:" + tok}}, &fakeStore{})
	rec := get(h, "/callback?state=s&code=c")
	if loc := rec.Header().Get("Location"); loc != "https://photos.example/login#rpcu-email=other%40example.org&rpcu-s="+tok {
		t.Fatalf("Location %q", loc)
	}
}

// A cookie from before trip tokens (or a forged "next" without one) never
// hands off: the normal page.
func TestHandoffNeedsAToken(t *testing.T) {
	for _, next := range []string{"signup", "verify", "login", "signup:", "signup:bad"} {
		h := newServer(t, fakeAuth{id: auth.Identity{Subject: "u1", Email: "someone@example.org", Next: next}}, &fakeStore{})
		rec := get(h, "/callback?state=s&code=c")
		if rec.Code != http.StatusOK || rec.Header().Get("Location") != "" {
			t.Errorf("next=%q: status %d Location %q", next, rec.Code, rec.Header().Get("Location"))
		}
	}
}
