package config

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestLoad(t *testing.T) {
	c, err := Load(env(map[string]string{
		"ENTE_CODE_PUBLIC_URL":         "https://photos-code.rpcu.io/",
		"ENTE_CODE_OIDC_CLIENT_ID":     "id",
		"ENTE_CODE_OIDC_CLIENT_SECRET": "secret",
		"ENTE_CODE_DATABASE_URL":       "postgres://x",
		"ENTE_CODE_HASH_KEY":           "KXYiG07wC7GIgvCSdg+WmyWdXDAn6XKYJtp/wkEU7x573+byBRAYtpTP0wwvi8i/4l37uicX1dVTUzwH3sLZyw==",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Issuer != DefaultIssuer || c.PublicURL != "https://photos-code.rpcu.io" || c.Port != "8080" || len(c.HashKey) != 64 {
		t.Errorf("%+v", c)
	}
}

func TestLoadReportsEverythingWithoutValues(t *testing.T) {
	_, err := Load(env(map[string]string{
		"ENTE_CODE_PUBLIC_URL":   "http://insecure.example",
		"ENTE_CODE_HASH_KEY":     "not base64 !!",
		"ENTE_CODE_DATABASE_URL": "postgres://user:hunter2@db",
	}))
	if err == nil {
		t.Fatal("accepted")
	}
	msg := err.Error()
	for _, want := range []string{"OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "PUBLIC_URL must be", "HASH_KEY is not"} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in %q", want, msg)
		}
	}
	if strings.Contains(msg, "hunter2") {
		t.Error("an error quotes a secret")
	}
}
