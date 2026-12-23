package oauth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The issuer's name does not resolve, so any request that skips the socket fails.
func TestOIDCOAuthClientSignsInOnlyThroughTheSocket(t *testing.T) {
	const issuer = "https://idp.invalid/application/o/pentagi/"
	const nonce = "nonce-value"

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	segment := func(v any) string {
		raw, _ := json.Marshal(v)
		return b64(raw)
	}
	signed := segment(map[string]string{"alg": "RS256", "kid": "k"}) + "." + segment(map[string]any{
		"iss": issuer, "aud": "pentagi", "sub": "1", "nonce": nonce,
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(),
	})
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}

	seen := map[string]bool{}
	reply := func(v any) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "idp.invalid" {
				t.Errorf("Host = %q, want idp.invalid", r.Host)
			}
			seen[r.URL.Path] = true
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(v)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/application/o/pentagi/.well-known/openid-configuration", reply(map[string]any{
		"issuer":                                issuer,
		"authorization_endpoint":                "https://idp.invalid/authorize/",
		"token_endpoint":                        "https://idp.invalid/token/",
		"userinfo_endpoint":                     "https://idp.invalid/userinfo/",
		"jwks_uri":                              "https://idp.invalid/jwks/",
		"id_token_signing_alg_values_supported": []string{"RS256"},
	}))
	mux.HandleFunc("/token/", reply(map[string]any{
		"access_token": "a", "token_type": "Bearer", "expires_in": 3600, "id_token": signed + "." + b64(signature),
	}))
	mux.HandleFunc("/jwks/", reply(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "alg": "RS256", "use": "sig", "kid": "k",
		"n": b64(key.N.Bytes()), "e": b64(big.NewInt(int64(key.E)).Bytes()),
	}}}))
	// The ID token has no email, so this path is exercised too.
	mux.HandleFunc("/userinfo/", reply(map[string]any{"sub": "1", "email": "user@example.com", "email_verified": true}))

	// Not t.TempDir(): its path can exceed the length limit for unix sockets.
	dir, err := os.MkdirTemp("", "oidc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: mux}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })

	discoveryCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	client, err := NewOIDCOAuthClient(discoveryCtx, issuer, "pentagi", "client-secret",
		"https://pentagi.example.com/api/v1/auth/login-callback", nil, socket)
	cancel() // as the router does: later requests must not depend on this context
	if err != nil {
		t.Fatalf("discovery failed: %v", err)
	}

	token, err := client.Exchange(context.Background(), "code")
	if err != nil {
		t.Fatalf("Exchange() failed: %v", err)
	}
	email, verified, err := client.ResolveEmail(context.Background(), nonce, token)
	if err != nil {
		t.Fatalf("ResolveEmail() failed: %v", err)
	}
	if email != "user@example.com" || !verified {
		t.Errorf("ResolveEmail() = %q, %v", email, verified)
	}
	if len(seen) != 4 {
		t.Errorf("requests over the socket = %v, want discovery, token, keys and userinfo", seen)
	}
}
