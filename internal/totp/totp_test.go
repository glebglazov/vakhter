package totp

import (
	"encoding/base32"
	"fmt"
	"strings"
	"testing"
	"time"
)

// The SHA-1 test vectors of RFC 6238 appendix B have 8 digits; a 6-digit code
// is the last 6 of them.
func TestCodesMatchTheRFC6238SHA1Vectors(t *testing.T) {
	seed := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, form := range []string{
		seed,
		strings.ToLower(strings.TrimRight(seed, "=")),
		"otpauth://totp/AWS:gleb?secret=" + strings.TrimRight(seed, "=") + "&issuer=AWS&algorithm=SHA1&digits=6&period=30",
		"otpauth://totp/AWS?secret=" + strings.TrimRight(seed, "="),
	} {
		key, err := Parse(form)
		if err != nil {
			t.Fatalf("%q: %v", form, err)
		}
		for _, v := range []struct {
			unix int64
			code string
		}{
			{59, "94287082"}, {1111111109, "07081804"}, {1111111111, "14050471"},
			{1234567890, "89005924"}, {2000000000, "69279037"}, {20000000000, "65353130"},
		} {
			if got := key.Code(Step(time.Unix(v.unix, 0))); got != v.code[2:] {
				t.Fatalf("%q at %d: %s, want %s", form, v.unix, got, v.code[2:])
			}
		}
	}
}

func TestStepsAreThirtySeconds(t *testing.T) {
	if Step(time.Unix(59, 0)) != 1 || Step(time.Unix(60, 0)) != 2 || !StepStart(2).Equal(time.Unix(60, 0)) {
		t.Fatal("wrong steps")
	}
}

func TestParseRefusesWhatAWSDoesNotTakeAndNeverPrintsTheSeed(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	for _, c := range []struct{ text, want string }{
		{"otpauth://totp/x?secret=" + secret + "&algorithm=SHA256", "another algorithm than SHA1"},
		{"otpauth://totp/x?secret=" + secret + "&digits=8", "another digits than 6"},
		{"otpauth://totp/x?secret=" + secret + "&period=60", "another period than 30"},
		{"otpauth://totp/x?algorithm=SHA1secret=" + secret, "another algorithm than SHA1"}, // a & is missing
		{"otpauth://hotp/x?secret=" + secret + "&counter=1", "not of type totp"},
		{"otpauth://totp/x?issuer=AWS", "no secret"},
		{"not base32! " + secret, "not base32"},
		{"", "empty"},
	} {
		_, err := Parse(c.text)
		if err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), secret) {
			t.Fatalf("%q: %v", c.text, err)
		}
	}
	key, _ := Parse(secret)
	for _, out := range []string{fmt.Sprint(key), fmt.Sprintf("%#v", key), fmt.Sprintf("%+v", key)} {
		if out != "[totp seed]" {
			t.Fatalf("printed %q", out)
		}
	}
}
