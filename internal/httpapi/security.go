package httpapi

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"

	"github.com/jonreyna/bgpsieve"
)

var (
	// ErrUnauthorized indicates missing or invalid admin bearer credentials.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrAdminDisabled indicates admin endpoints are disabled because no admin token is configured.
	ErrAdminDisabled = errors.New("admin endpoint disabled")
	// ErrTooManyConcurrent indicates the server concurrency semaphore is saturated.
	ErrTooManyConcurrent = errors.New("too many concurrent requests")
	// ErrLimitExceeded indicates a configured request safety limit was exceeded.
	ErrLimitExceeded = errors.New("request safety limit exceeded")

	safeIRRdTokenRe = regexp.MustCompile(`^[A-Za-z0-9.:/_^+-]+$`)
)

func resolveAllowlistedBackend(backends map[string]string, defaultBackend, requested string) (name, addr string, err error) {

	name = strings.TrimSpace(requested)
	if name == "" {
		name = defaultBackend
	}

	addr, ok := backends[name]
	if !ok {
		return "", "", &bgpsieve.ValidationError{
			Field:  "backend",
			Reason: fmt.Sprintf("unknown or non-allowlisted backend %q", name),
		}
	}

	return name, addr, nil
}

func validateSafeTokens(field string, values []string) error {

	for _, v := range values {
		if !safeIRRdTokenRe.MatchString(v) {
			return &bgpsieve.ValidationError{
				Field:  field,
				Reason: fmt.Sprintf("contains disallowed characters: %q", v),
			}
		}
	}

	return nil
}

func checkAdminAuth(r *http.Request, configuredToken string) error {

	if configuredToken == "" {
		return ErrAdminDisabled
	}

	auth := r.Header.Get("Authorization")
	token, ok := strings.CutPrefix(auth, "Bearer ")
	if !ok || token == "" {
		return ErrUnauthorized
	}

	if subtle.ConstantTimeCompare([]byte(token), []byte(configuredToken)) != 1 {
		return ErrUnauthorized
	}

	return nil
}

func isAdminAuthorized(r *http.Request, configuredToken string) bool {
	return configuredToken != "" && checkAdminAuth(r, configuredToken) == nil
}

func corsMiddleware(allowedOrigins []string, next http.Handler) http.Handler {

	if len(allowedOrigins) == 0 {
		return next
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && slices.Contains(allowedOrigins, origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Add("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Accept, Authorization, Cache-Control, Content-Type, If-None-Match, traceparent, tracestate")
			w.Header().Set("Access-Control-Expose-Headers", "ETag, Warning, X-Cache")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}
