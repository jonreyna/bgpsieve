package httpapi

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve"
)

const (
	maxHTTPNameLen            = 128
	maxHTTPMatchLen           = 256
	maxHTTPCustomFormatLen    = 512
	maxHTTPSourcesPerReq      = 16
	maxHTTPSourceTokenLen     = 64
	streamBufSize             = 32 * 1024
	maxAdminLogLevelBodyBytes = 4096

	fieldBody        = "body"
	fieldMatch       = "match"
	fieldMaxPrefixes = "max_prefixes"
	fieldStatus      = "status"
	labelUnknown     = "unknown"
	sourceTypeNone   = "none"
	reasonByteRange  = "must be 0..255"
)

var (
	// ErrUnauthorized indicates missing or invalid admin bearer credentials.
	ErrUnauthorized = errors.New("unauthorized")
	// ErrAdminDisabled indicates admin endpoints are disabled because no admin token is configured.
	ErrAdminDisabled = errors.New("admin disabled")
	// ErrTooManyConcurrent indicates the server concurrency semaphore is saturated.
	ErrTooManyConcurrent = errors.New("too many concurrent")
	// ErrLimitExceeded indicates a configured request safety limit was exceeded.
	ErrLimitExceeded = errors.New("limit exceeded")

	errUnexpectedResponse = errors.New("unexpected response")
	errUnexpectedEntries  = errors.New("unexpected entries")
	errUnexpectedValue    = errors.New("unexpected value")
	errInvalidVRPURL      = errors.New("invalid vrp url")
	errUnexpectedStatus   = errors.New("unexpected status")

	safeIRRdTokenRe = regexp.MustCompile(`^[A-Za-z0-9.:/_^+-]+$`)
	safeHTTPNameRe  = regexp.MustCompile(`^[A-Za-z0-9._:/-]+$`)
)

func resolveAllowlistedBackend(
	backends map[string]string,
	defaultBackend, requested string,
) (string, string, error) {

	name := strings.TrimSpace(requested)
	if name == "" {
		name = defaultBackend
	}

	addr, ok := backends[name]
	if !ok {
		return "", "", &bgpsieve.ErrorValidation{
			Field:  "backend",
			Reason: fmt.Sprintf("unknown or non-allowlisted backend %q", name),
		}
	}

	return name, addr, nil
}

func validateSafeTokens(field string, values []string) error {

	for _, v := range values {
		if !safeIRRdTokenRe.MatchString(v) {
			return &bgpsieve.ErrorValidation{
				Field:  field,
				Reason: fmt.Sprintf("contains disallowed characters: %q", v),
			}
		}
	}

	return nil
}

func validateSourcesLimit(sources []string) error {

	if len(sources) > maxHTTPSourcesPerReq {
		return fmt.Errorf("%w: source count %d exceeds limit %d", ErrLimitExceeded, len(sources), maxHTTPSourcesPerReq)
	}

	for _, s := range sources {
		if len(s) > maxHTTPSourceTokenLen {
			return &bgpsieve.ErrorValidation{
				Field:  "sources",
				Reason: fmt.Sprintf("source token exceeds maximum length of %d bytes", maxHTTPSourceTokenLen),
			}
		}
	}

	return validateSafeTokens("sources", sources)
}

func validateSafeHTTPName(name string) error {

	if name == "" {
		return nil
	}

	if len(name) > maxHTTPNameLen {
		return &bgpsieve.ErrorValidation{
			Field:  "name",
			Reason: fmt.Sprintf("exceeds maximum length of %d bytes", maxHTTPNameLen),
		}
	}

	if !safeHTTPNameRe.MatchString(name) {
		return &bgpsieve.ErrorValidation{
			Field:  "name",
			Reason: fmt.Sprintf("contains disallowed characters: %q", name),
		}
	}

	return nil
}

func validateSafeHTTPMatch(match string) error {

	if match == "" {
		return nil
	}

	if len(match) > maxHTTPMatchLen {
		return &bgpsieve.ErrorValidation{
			Field:  fieldMatch,
			Reason: fmt.Sprintf("exceeds maximum length of %d bytes", maxHTTPMatchLen),
		}
	}

	if strings.Contains(match, "/*") || strings.Contains(match, "*/") || strings.ContainsRune(match, '#') {
		return &bgpsieve.ErrorValidation{
			Field:  fieldMatch,
			Reason: "contains disallowed comment characters",
		}
	}

	for _, r := range match {
		if r < 0x20 || r >= 0x7f || r == '{' || r == '}' || r == ';' {
			return &bgpsieve.ErrorValidation{
				Field:  fieldMatch,
				Reason: "contains disallowed control or configuration-delimiter characters",
			}
		}
	}

	return nil
}

func checkAdminAuth(request *http.Request, configuredToken string) error {

	if configuredToken == "" {
		return ErrAdminDisabled
	}

	auth := request.Header.Get("Authorization")
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "Bearer ") {
		return ErrUnauthorized
	}

	token := auth[7:]
	if token == "" {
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

func hstsMiddleware(maxAge time.Duration, next http.Handler) http.Handler {

	seconds := int64(maxAge / time.Second)
	if seconds <= 0 {
		return next
	}

	value := "max-age=" + strconv.FormatInt(seconds, 10)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", value)
		next.ServeHTTP(w, r)
	})
}

func corsMiddleware(allowedOrigins []string, next http.Handler) http.Handler {

	if len(allowedOrigins) == 0 {
		return next
	}

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {

		writer.Header().Add("Vary", "Origin")
		origin := request.Header.Get("Origin")
		if origin != "" && slices.Contains(allowedOrigins, origin) {
			writer.Header().Set("Access-Control-Allow-Origin", origin)
			writer.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			writer.Header().Set(
				"Access-Control-Allow-Headers",
				"Accept, Authorization, Cache-Control, Content-Type, If-None-Match, traceparent, tracestate",
			)
			writer.Header().Set("Access-Control-Expose-Headers", "ETag, Warning, X-Cache")
			if request.Method == http.MethodOptions {
				writer.WriteHeader(http.StatusNoContent)
				return
			}
		}

		next.ServeHTTP(writer, request)
	})
}
