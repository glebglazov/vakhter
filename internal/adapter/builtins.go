package adapter

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	starlarkjson "go.starlark.net/lib/json"
	"go.starlark.net/starlark"
	"go.starlark.net/starlarkstruct"
)

// universe is the whole of what a script can call besides the language itself:
// hashing, encoding, JSON, the clock, and JWT signing. None reaches the network
// or a file.
func universe() starlark.StringDict {
	return starlark.StringDict{
		"hmac_sha256": starlark.NewBuiltin("hmac_sha256", hmacSHA256),
		"sha256":      starlark.NewBuiltin("sha256", sha256Sum),
		"hex":         starlark.NewBuiltin("hex", hexEncode),
		"now":         starlark.NewBuiltin("now", now),
		"sign_jwt":    starlark.NewBuiltin("sign_jwt", signJWT),
		"json":        starlarkjson.Module,
		"base64": &starlarkstruct.Module{Name: "base64", Members: starlark.StringDict{
			"encode":     starlark.NewBuiltin("base64.encode", b64(base64.StdEncoding, false)),
			"decode":     starlark.NewBuiltin("base64.decode", b64(base64.StdEncoding, true)),
			"url_encode": starlark.NewBuiltin("base64.url_encode", b64(base64.RawURLEncoding, false)),
			"url_decode": starlark.NewBuiltin("base64.url_decode", b64(base64.RawURLEncoding, true)),
		}},
	}
}

// data reads a string or a bytes argument.
func data(v starlark.Value) ([]byte, bool) {
	switch x := v.(type) {
	case starlark.String:
		return []byte(x), true
	case starlark.Bytes:
		return []byte(x), true
	}
	return nil, false
}

func twoData(b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple, n1, n2 string) (a, c []byte, err error) {
	var x, y starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kw, n1, &x, n2, &y); err != nil {
		return nil, nil, err
	}
	a, ok1 := data(x)
	c, ok2 := data(y)
	if !ok1 || !ok2 {
		return nil, nil, fmt.Errorf("%s: %s and %s must be a string or bytes", b.Name(), n1, n2)
	}
	return a, c, nil
}

// hmacSHA256(key, message) is the HMAC-SHA256 as bytes.
func hmacSHA256(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	key, msg, err := twoData(b, args, kw, "key", "message")
	if err != nil {
		return nil, err
	}
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return starlark.Bytes(m.Sum(nil)), nil
}

func sha256Sum(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	var x starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kw, "data", &x); err != nil {
		return nil, err
	}
	d, ok := data(x)
	if !ok {
		return nil, fmt.Errorf("sha256: data must be a string or bytes")
	}
	sum := sha256.Sum256(d)
	return starlark.Bytes(sum[:]), nil
}

func hexEncode(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	var x starlark.Value
	if err := starlark.UnpackArgs(b.Name(), args, kw, "data", &x); err != nil {
		return nil, err
	}
	d, ok := data(x)
	if !ok {
		return nil, fmt.Errorf("hex: data must be a string or bytes")
	}
	return starlark.String(hex.EncodeToString(d)), nil
}

// now is the Unix time in seconds, from the clock of the call.
func now(th *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	if err := starlark.UnpackArgs(b.Name(), args, kw); err != nil {
		return nil, err
	}
	return starlark.MakeInt64(th.Local(clockKey).(Clock)().Unix()), nil
}

type encoding interface {
	EncodeToString([]byte) string
	DecodeString(string) ([]byte, error)
}

// b64 encodes to a string and decodes to bytes. The URL form has no padding,
// as in a JWT, and its decoder takes either form.
func b64(enc encoding, decode bool) func(*starlark.Thread, *starlark.Builtin, starlark.Tuple, []starlark.Tuple) (starlark.Value, error) {
	return func(_ *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
		var x starlark.Value
		if err := starlark.UnpackArgs(b.Name(), args, kw, "data", &x); err != nil {
			return nil, err
		}
		d, ok := data(x)
		if !ok {
			return nil, fmt.Errorf("%s: data must be a string or bytes", b.Name())
		}
		if !decode {
			return starlark.String(enc.EncodeToString(d)), nil
		}
		text := string(d)
		if enc == encoding(base64.RawURLEncoding) {
			text = trimPadding(text)
		}
		out, err := enc.DecodeString(text)
		if err != nil {
			return nil, fmt.Errorf("%s: not valid base64", b.Name())
		}
		return starlark.Bytes(out), nil
	}
}

func trimPadding(s string) string {
	for len(s) > 0 && s[len(s)-1] == '=' {
		s = s[:len(s)-1]
	}
	return s
}

// signJWT(alg, key, claims, headers=None) is a compact JWT. alg is "RS256" or
// "ES256", with key the PEM of a private key, or "HS256", with key the shared
// secret. claims is a dict; headers adds fields such as kid to the JWT header.
func signJWT(th *starlark.Thread, b *starlark.Builtin, args starlark.Tuple, kw []starlark.Tuple) (starlark.Value, error) {
	var alg string
	var key, claims starlark.Value
	var extra starlark.Value = starlark.None
	if err := starlark.UnpackArgs(b.Name(), args, kw, "alg", &alg, "key", &key, "claims", &claims, "headers?", &extra); err != nil {
		return nil, err
	}
	keyBytes, ok := data(key)
	if !ok {
		return nil, errors.New("sign_jwt: key must be a string or bytes")
	}
	header := map[string]any{"alg": alg, "typ": "JWT"}
	if extra != starlark.None {
		d, ok := extra.(*starlark.Dict)
		if !ok {
			return nil, errors.New("sign_jwt: headers must be a dict")
		}
		for _, item := range d.Items() {
			k, ok := starlark.AsString(item[0])
			v, ok2 := starlark.AsString(item[1])
			if !ok || !ok2 {
				return nil, errors.New("sign_jwt: headers hold strings")
			}
			if k != "alg" {
				header[k] = v
			}
		}
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return nil, errors.New("sign_jwt: header cannot be written")
	}
	claimsJSON, err := starlark.Call(th, starlarkjson.Module.Members["encode"], starlark.Tuple{claims}, nil)
	if err != nil {
		return nil, errors.New("sign_jwt: claims cannot be written as JSON")
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(headerJSON) + "." + enc.EncodeToString([]byte(claimsJSON.(starlark.String)))
	sig, err := sign(alg, keyBytes, []byte(signing))
	if err != nil {
		return nil, err
	}
	return starlark.String(signing + "." + enc.EncodeToString(sig)), nil
}

// sign makes the signature of a JWT. Its errors name the algorithm and never the key.
func sign(alg string, key, msg []byte) ([]byte, error) {
	switch alg {
	case "HS256":
		m := hmac.New(sha256.New, key)
		m.Write(msg)
		return m.Sum(nil), nil
	case "RS256":
		k, err := privateKey(key)
		rk, ok := k.(*rsa.PrivateKey)
		if err != nil || !ok {
			return nil, errors.New("sign_jwt: RS256 needs the PEM of an RSA private key")
		}
		sum := sha256.Sum256(msg)
		return rsa.SignPKCS1v15(rand.Reader, rk, crypto.SHA256, sum[:])
	case "ES256":
		k, err := privateKey(key)
		ek, ok := k.(*ecdsa.PrivateKey)
		if err != nil || !ok || ek.Curve.Params().BitSize != 256 {
			return nil, errors.New("sign_jwt: ES256 needs the PEM of a P-256 private key")
		}
		sum := sha256.Sum256(msg)
		r, s, err := ecdsa.Sign(rand.Reader, ek, sum[:])
		if err != nil {
			return nil, errors.New("sign_jwt: ES256 signing failed")
		}
		out := make([]byte, 64)
		r.FillBytes(out[:32])
		s.FillBytes(out[32:])
		return out, nil
	}
	return nil, fmt.Errorf("sign_jwt: alg must be RS256, ES256 or HS256, got %q", alg)
}

// privateKey reads a PEM private key in PKCS#1, SEC 1 or PKCS#8 form.
func privateKey(pemBytes []byte) (crypto.PrivateKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("not PEM")
	}
	if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return k, nil
	}
	return x509.ParseECPrivateKey(block.Bytes)
}
