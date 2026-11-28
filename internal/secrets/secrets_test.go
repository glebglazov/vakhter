package secrets

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestSecretNeverPrints(t *testing.T) {
	s := Secret{value: "s3cr3t"}
	for _, out := range []string{fmt.Sprintf("%v", s), fmt.Sprintf("%s", s), fmt.Sprintf("%#v", s), fmt.Sprintf("%+v", s), fmt.Sprintf("%v", []Secret{s}), fmt.Sprintf("%v", Vault{ID{"t", "n"}: s})} {
		if strings.Contains(out, "s3cr3t") {
			t.Fatalf("leak: %s", out)
		}
	}
	if s.Value() != "s3cr3t" {
		t.Fatal("Value lost")
	}
}

func TestLoadNamesEachFailedSecretWithItsReasonAndNoValue(t *testing.T) {
	resolve := func(_ context.Context, ref Reference) (string, error) {
		if strings.Contains(string(ref), "bad") {
			return "", errors.New("authorization prompt dismissed")
		}
		return "g00d-secret", nil
	}
	_, err := Load(context.Background(), map[ID]Reference{{"t", "good"}: "op://v/good/f", {"t", "bad1"}: "op://v/bad/f", {"t", "bad2"}: "op://v/bad2/f"}, resolve)
	if err == nil ||
		!strings.Contains(err.Error(), "t/bad1 (op://v/bad/f): authorization prompt dismissed") ||
		!strings.Contains(err.Error(), "t/bad2 (op://v/bad2/f): authorization prompt dismissed") ||
		strings.Contains(err.Error(), "t/good") {
		t.Fatalf("err = %v", err)
	}
	v, err := Load(context.Background(), map[ID]Reference{{"t", "good"}: "op://v/good/f"}, resolve)
	if err != nil || v[ID{"t", "good"}].Value() != "g00d-secret" {
		t.Fatalf("%v %v", v, err)
	}
}
