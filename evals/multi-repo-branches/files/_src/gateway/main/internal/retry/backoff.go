package retry

import (
	"math/rand"
	"time"
)

// Wait returns how long to sleep before retry number n. The random part keeps
// clients from retrying in step with each other.
func Wait(n int) time.Duration {
	base := time.Duration(100*(1<<n)) * time.Millisecond
	return base + time.Duration(rand.Int63n(int64(base/2)))
}
