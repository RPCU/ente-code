// Package config reads the ENTE_CODE_* environment variables.
package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// DefaultIssuer is RPCU's Zitadel.
const DefaultIssuer = "https://rpcu-gabeck.eu1.zitadel.cloud"

// DefaultEnteWebURL is RPCU's Ente web app.
const DefaultEnteWebURL = "https://photos.rpcu.io"

// Config is the validated configuration.
type Config struct {
	// Port is LISTEN_PORT: Kubernetes sets ENTE_CODE_PORT=tcp://… itself for a
	// Service named ente-code.
	Port string
	// PublicURL is the address users open, e.g. https://photos-code.rpcu.io.
	PublicURL    string
	Issuer       string
	ClientID     string
	ClientSecret string
	// DatabaseURL reaches Ente's Postgres as a role that can only read otts.
	DatabaseURL string
	// HashKey is Ente's key.hash, decoded: emails are looked up by their hash.
	HashKey []byte
	// EnteWebURL is Ente's web app, e.g. https://photos.rpcu.io: the only
	// place this page sends people back to (its /signup and /verify).
	EnteWebURL string
}

// Load reads the configuration and reports every problem at once. Values are
// never part of an error: some are secrets.
func Load(getenv func(string) string) (Config, error) {
	get := func(name, fallback string) string {
		if v := strings.TrimSpace(getenv("ENTE_CODE_" + name)); v != "" {
			return v
		}
		return fallback
	}
	c := Config{
		Port:         get("LISTEN_PORT", "8080"),
		PublicURL:    strings.TrimRight(get("PUBLIC_URL", ""), "/"),
		Issuer:       strings.TrimRight(get("OIDC_ISSUER", DefaultIssuer), "/"),
		ClientID:     get("OIDC_CLIENT_ID", ""),
		ClientSecret: get("OIDC_CLIENT_SECRET", ""),
		DatabaseURL:  get("DATABASE_URL", ""),
		EnteWebURL:   strings.TrimRight(get("ENTE_WEB_URL", DefaultEnteWebURL), "/"),
	}
	var errs []error
	for _, r := range []struct{ name, value string }{
		{"PUBLIC_URL", c.PublicURL},
		{"OIDC_CLIENT_ID", c.ClientID},
		{"OIDC_CLIENT_SECRET", c.ClientSecret},
		{"DATABASE_URL", c.DatabaseURL},
	} {
		if r.value == "" {
			errs = append(errs, fmt.Errorf("ENTE_CODE_%s is required", r.name))
		}
	}
	for _, r := range []struct{ name, value string }{{"PUBLIC_URL", c.PublicURL}, {"OIDC_ISSUER", c.Issuer}, {"ENTE_WEB_URL", c.EnteWebURL}} {
		if u, err := url.Parse(r.value); r.value != "" && (err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "") {
			errs = append(errs, fmt.Errorf("ENTE_CODE_%s must be an https:// address", r.name))
		}
	}
	// Decoded the way museum decodes key.hash (standard base64).
	key, err := base64.StdEncoding.DecodeString(get("HASH_KEY", ""))
	switch {
	case err != nil:
		errs = append(errs, errors.New("ENTE_CODE_HASH_KEY is not standard base64"))
	case len(key) == 0:
		errs = append(errs, errors.New("ENTE_CODE_HASH_KEY is required"))
	case len(key) > 64:
		// BLAKE2b keys are at most 64 bytes; museum would fail the same way.
		errs = append(errs, errors.New("ENTE_CODE_HASH_KEY is longer than 64 bytes"))
	}
	c.HashKey = key
	return c, errors.Join(errs...)
}
