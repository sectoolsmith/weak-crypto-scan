package main

import (
	"log"
	"net/http"

	"example.com/shop/gateway/internal/cache"
	"example.com/shop/gateway/internal/proxy"
	"example.com/shop/gateway/internal/session"
	"example.com/shop/gateway/internal/sign"
)

func main() {
	upstream := proxy.New("https://billing.internal.example")
	mux := http.NewServeMux()
	mux.HandleFunc("/login", session.LoginHandler)
	mux.Handle("/api/", session.Require(cache.WithETag(sign.Outgoing(upstream))))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
