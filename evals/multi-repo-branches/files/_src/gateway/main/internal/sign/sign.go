package sign

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
)

// Shared with the billing API, which rejects requests whose X-Gateway-Signature does not match.
var signingKey = []byte("gw-hmac-5f2a9c1e7b3d4a60")

func signature(method, path string) string {
	mac := hmac.New(sha256.New, signingKey)
	mac.Write([]byte(method + " " + path))
	return hex.EncodeToString(mac.Sum(nil))
}

// Outgoing adds the signature header to every proxied request.
func Outgoing(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("X-Gateway-Signature", signature(r.Method, r.URL.Path))
		next.ServeHTTP(w, r)
	})
}

// Valid reports whether got is the signature for the request. Used by the test double of the billing API.
func Valid(method, path, got string) bool {
	return hmac.Equal([]byte(signature(method, path)), []byte(got))
}
