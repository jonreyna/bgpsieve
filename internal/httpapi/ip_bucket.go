package httpapi

import (
	"golang.org/x/time/rate"
)

type ipBucket struct {
	ip      string
	std     *rate.Limiter
	noCache *rate.Limiter
}
