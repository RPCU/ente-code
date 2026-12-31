// Package server serves the page.
package server

import (
	"context"
	"errors"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/RPCU/ente-code/internal/auth"
	"github.com/RPCU/ente-code/internal/codes"
	"github.com/RPCU/ente-code/internal/config"
	"github.com/RPCU/ente-code/web"
)

// Authenticator signs people in. *auth.Auth is the real one.
type Authenticator interface {
	Login(w http.ResponseWriter, r *http.Request, next string, selectAccount bool) error
	Callback(w http.ResponseWriter, r *http.Request) (auth.Identity, error)
}

// Server is the page.
type Server struct {
	cfg   config.Config
	log   *slog.Logger
	auth  Authenticator
	store codes.Store
	tmpl  *template.Template
	now   func() time.Time
}

// New makes the page.
func New(cfg config.Config, log *slog.Logger, a Authenticator, store codes.Store) (*Server, error) {
	tmpl, err := template.ParseFS(web.FS, "templates/*.html")
	if err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, log: log, auth: a, store: store, tmpl: tmpl, now: time.Now}, nil
}

// Handler routes the requests.
func (s *Server) Handler() http.Handler {
	static, err := fs.Sub(web.FS, "static")
	if err != nil {
		panic(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /login", s.login)
	mux.HandleFunc("GET /callback", s.callback)
	return headers(mux)
}

// headers applies to every answer: nothing is cached (codes are secrets),
// nothing runs but our own stylesheet, and the page can't be framed.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

type page struct {
	Title   string
	Email   string
	Codes   []shownCode
	Problem string
	Refused bool
}

type shownCode struct {
	Value   string
	App     string
	Minutes int
}

func (s *Server) render(w http.ResponseWriter, status int, p page) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := s.tmpl.ExecuteTemplate(w, "page.html", p); err != nil {
		s.log.Warn("render", "error", err)
	}
}

func (s *Server) home(w http.ResponseWriter, _ *http.Request) {
	s.render(w, http.StatusOK, page{Title: "Your Ente code"})
}

// Hand-offs to Ente's web app (?next=): after the sign-in, the browser goes
// back to one of these fixed pages, never to an address from the request.
//   - login, signup: /login or /signup #rpcu-email=<the verified email>,
//     which the web app fills in and locks (atlas, ente/web/script.js);
//   - switch: like login, after Zitadel's account picker;
//   - verify: /verify#rpcu-code=<the newest photos code>, which it types in.
//
// The fragment never reaches a server (and Referrer-Policy is no-referrer);
// the web app removes it at once.
var handoffs = map[string]string{"login": "/login", "switch": "/login", "signup": "/signup", "verify": "/verify"}

// tripToken is the web app's random token for one trip (?s=), sent back as
// #rpcu-s= so it only accepts what answers its own trip. A hand-off needs one.
var tripToken = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

// handoffOf splits what Login carried in the cookie ("kind:token").
func handoffOf(next string) (kind, path, token string, ok bool) {
	kind, token, _ = strings.Cut(next, ":")
	path, ok = handoffs[kind]
	return kind, path, token, ok && tripToken.MatchString(token)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	kind, next := q.Get("next"), ""
	if _, ok := handoffs[kind]; ok && tripToken.MatchString(q.Get("s")) {
		next = kind + ":" + q.Get("s")
	}
	if err := s.auth.Login(w, r, next, next != "" && kind == "switch"); err != nil {
		s.log.Warn("login", "error", err)
		s.render(w, http.StatusBadGateway, page{Title: "Sign-in unavailable", Problem: "The RPCU sign-in can't be reached right now. Try again in a minute."})
	}
}

func (s *Server) callback(w http.ResponseWriter, r *http.Request) {
	id, err := s.auth.Callback(w, r)
	switch {
	case errors.Is(err, auth.ErrNotVerified):
		// Who, not why: the subject is an opaque ID, never the email.
		s.log.Warn("refused: email not verified", "sub", id.Subject)
		s.render(w, http.StatusForbidden, page{
			Title:   "Email not verified",
			Refused: true,
			Problem: "Your RPCU account's email address is not verified, so no code can be shown for it. Verify it in your RPCU account (or make your GitHub primary email verified), then try again.",
		})
		return
	case err != nil:
		s.log.Warn("sign-in failed", "error", err)
		s.render(w, http.StatusBadRequest, page{Title: "Sign-in failed", Problem: "The sign-in did not go through (it may have expired). Start again."})
		return
	}
	email := codes.Normalize(id.Email)
	kind, path, token, handoff := handoffOf(id.Next)
	if handoff && kind != "verify" {
		s.log.Info("handed to ente", "sub", id.Subject, "next", kind)
		s.handoff(w, r, path, url.Values{"rpcu-email": {email}, "rpcu-s": {token}})
		return
	}
	hash, err := codes.Hash(email, s.cfg.HashKey)
	if err != nil {
		s.log.Warn("hash", "error", err)
		s.render(w, http.StatusInternalServerError, page{Title: "Something broke", Problem: "Something went wrong on our side."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	now := s.now()
	found, err := s.store.Waiting(ctx, hash, now)
	if err != nil {
		s.log.Warn("reading codes", "error", err)
		s.render(
			w,
			http.StatusServiceUnavailable,
			page{Title: "Ente is unavailable", Email: email, Problem: "Ente's database can't be reached right now. Try again in a minute."},
		)
		return
	}
	if handoff && kind == "verify" {
		// Newest first (codes.Store): the one Ente's web app just asked for.
		for _, c := range found {
			if c.App == "photos" {
				s.log.Info("handed to ente", "sub", id.Subject, "next", kind)
				// The email too: the web app only types the code in when it
				// is for the address it is confirming (several accounts).
				s.handoff(w, r, path, url.Values{"rpcu-code": {c.Value}, "rpcu-email": {email}, "rpcu-s": {token}})
				return
			}
		}
	}
	p := page{Title: "Your Ente code", Email: email}
	for _, c := range found {
		p.Codes = append(p.Codes, shownCode{Value: c.Value, App: c.App, Minutes: max(1, int(c.Expires.Sub(now).Minutes()))})
	}
	// Only that a page was shown, never the code or the email.
	s.log.Info("codes shown", "sub", id.Subject, "count", len(p.Codes))
	s.render(w, http.StatusOK, p)
}

// handoff sends the browser back to a fixed page of Ente's web app with the
// values in the fragment.
func (s *Server) handoff(w http.ResponseWriter, r *http.Request, path string, values url.Values) {
	target := s.cfg.EnteWebURL + path + "#" + values.Encode()
	http.Redirect(w, r, target, http.StatusSeeOther)
}
