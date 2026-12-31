package codes

import (
	"encoding/base64"
	"testing"
)

// The expected values come from museum's own Hasher/GetHash
// (server/pkg/utils/crypto/crypto.go), with the sample key.hash of its
// configurations/local.yaml. If they stop matching, nobody finds their code.
func TestHashMatchesMuseum(t *testing.T) {
	key, err := base64.StdEncoding.DecodeString("KXYiG07wC7GIgvCSdg+WmyWdXDAn6XKYJtp/wkEU7x573+byBRAYtpTP0wwvi8i/4l37uicX1dVTUzwH3sLZyw==")
	if err != nil {
		t.Fatal(err)
	}
	for email, want := range map[string]string{
		"someone@example.org": "9c4okGL/0/vBy9yChAa026uBILm1sbnKseKQz7Pq2es=",
		"a.b+c@rpcu.io":       "c7YH3cgGnnc/MRHt+kMFEWbtEH8AnTu59BoEISyElm4=",
	} {
		got, err := Hash(email, key)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("Hash(%q) = %s, want %s", email, got, want)
		}
	}
}

func TestNormalize(t *testing.T) {
	if got := Normalize("  Someone@Example.ORG \n"); got != "someone@example.org" {
		t.Errorf("Normalize = %q", got)
	}
}
