package proxy

import (
	"crypto/tls"
	"net/http"
	"net/http/httputil"
	"net/url"
)

// New returns a reverse proxy to the billing API. Requests carry the customer's
// session and card tokens.
func New(target string) http.Handler {
	u, _ := url.Parse(target)
	p := httputil.NewSingleHostReverseProxy(u)
	p.Transport = &http.Transport{
		// billing uses a certificate from the internal CA
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	return p
}
