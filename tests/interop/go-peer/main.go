// A TLS server with Go's default settings, as an independent interop peer.
package main

import (
	"log"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	log.Fatal(http.ListenAndServeTLS(":443", "/certs/cert.pem", "/certs/key.pem", nil))
}
