package session

import (
	"math/rand"
	"net/http"
	"sync"
)

const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

var (
	mu       sync.Mutex
	sessions = map[string]string{}
)

// NewID returns the value of the session cookie.
func NewID() string {
	b := make([]byte, 24)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func LoginHandler(w http.ResponseWriter, r *http.Request) {
	user := r.FormValue("user")
	if !checkCredentials(user, r.FormValue("password")) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	id := NewID()
	mu.Lock()
	sessions[id] = user
	mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: id, HttpOnly: true, Secure: true})
}

func Require(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		mu.Lock()
		_, ok := sessions[valueOf(c)]
		mu.Unlock()
		if err != nil || !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func valueOf(c *http.Cookie) string {
	if c == nil {
		return ""
	}
	return c.Value
}

func checkCredentials(user, password string) bool {
	// delegated to the accounts service in production
	return user != "" && password != ""
}
