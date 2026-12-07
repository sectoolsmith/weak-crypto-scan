package cache

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"net/http"
)

type recorder struct {
	http.ResponseWriter
	buf bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) { return r.buf.Write(p) }

// WithETag lets browsers revalidate unchanged responses. The tag only has to change when the body does.
func WithETag(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		sum := md5.Sum(rec.buf.Bytes())
		tag := `"` + hex.EncodeToString(sum[:]) + `"`
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", tag)
		w.Write(rec.buf.Bytes())
	})
}
