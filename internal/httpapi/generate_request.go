package httpapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
)

const maxJSONRequestBodyBytes = 1 << 20 // 1 MiB

// GenerateRequest is the HTTP JSON payload accepted by POST /v1/generate.
type GenerateRequest struct {
	// Compat selects optional compatibility mode ("native", "bgpq3", or "bgpq4").
	Compat string `json:"compat,omitempty"`
	// Backend selects an allowlisted IRRd backend name (defaults to server default).
	Backend string `json:"backend,omitempty"`
	// Sources lists IRR sources in lookup priority order.
	Sources []string `json:"sources,omitempty"`
	// Vendor selects the target output vendor (for example, cisco, juniper, json).
	Vendor string `json:"vendor,omitempty"`
	// Generation selects prefix_list, eacl, route_filter_list, as_path, oas_path, or as_set.
	Generation string `json:"generation,omitempty"`
	// AddressFamily selects ipv4, ipv6, or mixed.
	AddressFamily string `json:"address_family,omitempty"`
	// Name sets the generated list or policy name (default "NN").
	Name string `json:"name,omitempty"`
	// Objects lists IRR objects, SOURCE::OBJECT pins, ASNs, prefixes, or ranges.
	Objects []string `json:"objects"`
	// Except lists case-insensitive objects to skip during expansion.
	Except []string `json:"except,omitempty"`
	// ASNumber sets the peer or replacement ASN (-f, -G, -a).
	ASNumber uint32 `json:"as_number,omitempty"`
	// ASWidth overrides the maximum ASNs emitted per line (-W).
	ASWidth *int `json:"as_width,omitempty"`
	// ASDot formats 32-bit ASNs using asdot notation (Cisco only).
	ASDot bool `json:"asdot,omitempty"`
	// Sequence emits sequence numbers in Cisco IOS prefix-lists (-s).
	Sequence bool `json:"sequence,omitempty"`
	// Match supplies extra Juniper route-filter match conditions (-M).
	Match string `json:"match,omitempty"`
	// CustomFormat supplies a user-defined -F format string when vendor is "format".
	CustomFormat string `json:"custom_format,omitempty"`
	// Aggregate enables exact prefix aggregation (-A).
	Aggregate bool `json:"aggregate,omitempty"`
	// HyperAggregate enables supernets-only hyperaggregation (-H).
	HyperAggregate bool `json:"hyperaggregate,omitempty"`
	// StripBogons drops RFC 1918/6598/documentation/default routes.
	StripBogons bool `json:"strip_bogons,omitempty"`
	// MaxPrefixes fails with 422 if emitted prefix count exceeds this ceiling.
	// Zero, or a value above the server's limits.max_prefixes, uses that limit.
	MaxPrefixes int `json:"max_prefixes,omitempty"`
	// RefineLow sets the minimum allowed mask length (-r).
	RefineLow uint8 `json:"refine_low,omitempty"`
	// RefineHigh sets the maximum allowed mask length (-R).
	RefineHigh uint8 `json:"refine_high,omitempty"`
	// MaxLength drops prefixes longer than this mask length (-m).
	MaxLength uint8 `json:"max_length,omitempty"`
	// MaxDepth limits client-side AS-SET recursion depth (-L).
	MaxDepth int `json:"max_depth,omitempty"`
	// ASN32 keeps 32-bit ASNs in bgpq3 compat mode (-3). Native and bgpq4
	// modes always keep them.
	ASN32 bool `json:"asn32,omitempty"`
	// AllowAS23456 retains transition AS23456 (-2).
	AllowAS23456 bool `json:"allow_as23456,omitempty"`
	// AllowSpecialASNs retains private/documentation/reserved ASNs (-p).
	AllowSpecialASNs bool `json:"allow_special_asns,omitempty"`
	// ValidateASNs prunes ASNs without registered routes (-w).
	ValidateASNs bool `json:"validate_asns,omitempty"`
	// Sequential disables IRRd pipelining (-T).
	Sequential bool `json:"sequential,omitempty"`
	// FailOnMissing returns 404 if any requested IRR object is missing or expands empty.
	FailOnMissing bool `json:"fail_on_missing,omitempty"`
	// NoDelete omits leading vendor deletion or replace statements.
	NoDelete bool `json:"no_delete,omitempty"`
	// RPKIDropInvalid prunes prefixes whose origins are all RPKI-Invalid using the server's VRP table.
	RPKIDropInvalid bool `json:"rpki_drop_invalid,omitempty"`
	// UnknownOriginPolicy controls prefixes with unknown origin during RPKI pruning ("keep", "drop", or "lookup").
	UnknownOriginPolicy string `json:"unknown_origin_policy,omitempty"`
}

// GenerateResponse is the JSON response envelope returned by POST /v1/generate
// and GET /v1/* endpoints when Accept does not prefer text/plain.
type GenerateResponse struct {
	// Vendor is the resolved vendor name.
	Vendor string `json:"vendor"`
	// Generation is the resolved generation mode.
	Generation string `json:"generation"`
	// Name is the resolved list or policy name.
	Name string `json:"name"`
	// AddressFamily is the resolved address family.
	AddressFamily string `json:"address_family"`
	// Stats reports expansion, transformation, and cache metadata.
	Stats GenerateStatsDTO `json:"stats"`
	// Config holds the rendered vendor configuration text.
	Config string `json:"config"`
	// Entries holds structured prefix entries for prefix-mode responses.
	Entries []GenerateEntryDTO `json:"entries,omitempty"`
	// ASNs holds sorted numeric ASNs for AS-mode responses.
	ASNs []uint32 `json:"asns,omitempty"`
}

// GenerateStatsDTO serializes expansion and cache telemetry in JSON responses.
type GenerateStatsDTO struct {
	// IPv4Prefixes is the emitted IPv4 prefix entry count.
	IPv4Prefixes int `json:"ipv4_prefixes"`
	// IPv6Prefixes is the emitted IPv6 prefix entry count.
	IPv6Prefixes int `json:"ipv6_prefixes"`
	// BogonsStripped is the count of bogon prefixes removed.
	BogonsStripped int `json:"bogons_stripped"`
	// SuggestedMaxPrefix is the recommended BGP session maximum-prefix ceiling.
	SuggestedMaxPrefix int `json:"suggested_max_prefix"`
	// ASNs is the total count of retained ASNs.
	ASNs int `json:"asns"`
	// IRRdQueries is the count of upstream IRRd wire commands issued.
	IRRdQueries int `json:"irrd_queries"`
	// IRRdDurationMs is the upstream IRRd duration in milliseconds.
	IRRdDurationMs int64 `json:"irrd_duration_ms"`
	// CacheHit reports whether the raw expansion was served from cache.
	CacheHit bool `json:"cache_hit"`
	// RPKIValid is the count of prefixes validated as RPKI-Valid during pruning.
	RPKIValid int `json:"rpki_valid,omitempty"`
	// RPKINotFound is the count of prefixes classified as RPKI-NotFound during pruning.
	RPKINotFound int `json:"rpki_not_found,omitempty"`
	// RPKIDroppedInvalid is the count of prefixes dropped as RPKI-Invalid during pruning.
	RPKIDroppedInvalid int `json:"rpki_dropped_invalid,omitempty"`
}

// GenerateEntryDTO represents a single prefix rule inside JSON responses.
type GenerateEntryDTO struct {
	// Prefix is the canonical CIDR prefix string.
	Prefix string `json:"prefix"`
	// Exact is true when the rule matches Prefix exactly without a length range.
	Exact bool `json:"exact"`
	// GreaterEqual is the minimum matched mask length when Exact is false.
	GreaterEqual uint8 `json:"greater_equal,omitempty"`
	// LessEqual is the maximum matched mask length when Exact is false.
	LessEqual uint8 `json:"less_equal,omitempty"`
}

type endpointGenerateRequest struct {
	request         bgpsieve.Request
	rpkiRevision    uint64
	accept          string
	ifNoneMatch     string
	publicCacheable bool
}

type endpointGenerateResponse struct {
	request         bgpsieve.Request
	result          *bgpsieve.Result
	accept          string
	etag            string
	cacheStatus     CacheStatus
	notModified     bool
	publicCacheable bool
}

func decodeGenerateRequest(deps *ServerDeps) func(context.Context, *http.Request) (any, error) {

	return func(_ context.Context, r *http.Request) (any, error) {
		limited := io.LimitReader(r.Body, maxJSONRequestBodyBytes+1)
		rawBody, err := io.ReadAll(limited)
		if err != nil {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: "failed to read request body"}
		}

		if len(rawBody) > maxJSONRequestBodyBytes {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: "request body exceeds 1 MiB limit"}
		}

		var dto GenerateRequest
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&dto); err != nil {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: fmt.Sprintf("invalid JSON: %v", err)}
		}

		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, &bgpsieve.ValidationError{Field: "body", Reason: "unexpected trailing data after JSON payload"}
		}

		return buildEndpointRequest(deps, &dto, r)
	}
}

func decodeConvenienceRequest(deps *ServerDeps, gen bgpsieve.Generation) func(context.Context, *http.Request) (any, error) {

	return func(_ context.Context, r *http.Request) (any, error) {
		q := r.URL.Query()
		vendor := strings.TrimSpace(r.PathValue("vendor"))
		obj := strings.TrimSpace(r.PathValue("object"))

		dto := GenerateRequest{
			Backend:             q.Get("backend"),
			Vendor:              vendor,
			Generation:          string(gen),
			AddressFamily:       normalizeQueryAF(q.Get("af")),
			Name:                q.Get("name"),
			Objects:             []string{obj},
			Aggregate:           parseQueryBool(q.Get("aggregate")),
			HyperAggregate:      parseQueryBool(q.Get("hyperaggregate")),
			StripBogons:         parseQueryBool(q.Get("strip_bogons")),
			ASN32:               parseQueryBool(q.Get("asn32")),
			ValidateASNs:        parseQueryBool(q.Get("validate_asns")),
			Match:               q.Get("match"),
			RPKIDropInvalid:     parseQueryBool(q.Get("rpki_drop_invalid")),
			UnknownOriginPolicy: q.Get("unknown_origin"),
		}

		if src := strings.TrimSpace(q.Get("sources")); src != "" {
			for s := range strings.SplitSeq(src, ",") {
				if s = strings.TrimSpace(s); s != "" {
					dto.Sources = append(dto.Sources, s)
				}
			}
		}

		if gen == bgpsieve.GenASPath && strings.EqualFold(strings.TrimSpace(q.Get("direction")), "out") {
			dto.Generation = string(bgpsieve.GenOASPath)
		}

		if err := parseConvenienceNumericParams(&dto, q); err != nil {
			return nil, err
		}

		return buildEndpointRequest(deps, &dto, r)
	}
}

func parseConvenienceNumericParams(dto *GenerateRequest, q map[string][]string) error {

	get := func(k string) string {
		if vals := q[k]; len(vals) > 0 {
			return strings.TrimSpace(vals[0])
		}

		return ""
	}

	if raw := get("asn"); raw != "" {
		a, err := asn.Parse(raw)
		if err != nil {
			return &bgpsieve.ValidationError{Field: "as_number", Reason: fmt.Sprintf("invalid asn %q", raw)}
		}

		dto.ASNumber = uint32(a)
	}

	if raw := get("max_prefixes"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return &bgpsieve.ValidationError{Field: "max_prefixes", Reason: "must be an integer"}
		}

		dto.MaxPrefixes = v
	}

	if raw := get("refine_low"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return &bgpsieve.ValidationError{Field: "refine_low", Reason: "must be 0..255"}
		}

		dto.RefineLow = uint8(v)
	}

	if raw := get("refine_high"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return &bgpsieve.ValidationError{Field: "refine_high", Reason: "must be 0..255"}
		}

		dto.RefineHigh = uint8(v)
	}

	if raw := get("max_length"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return &bgpsieve.ValidationError{Field: "max_length", Reason: "must be 0..255"}
		}

		dto.MaxLength = uint8(v)
	}

	if raw := get("max_depth"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return &bgpsieve.ValidationError{Field: "max_depth", Reason: "must be an integer"}
		}

		dto.MaxDepth = v
	}

	return nil
}

func buildEndpointRequest(deps *ServerDeps, dto *GenerateRequest, r *http.Request) (*endpointGenerateRequest, error) {

	backendName, backendAddr, err := resolveAllowlistedBackend(deps.Config.IRRd.Backends, deps.Config.IRRd.DefaultBackend, dto.Backend)
	if err != nil {
		return nil, err
	}

	if len(dto.Objects)+len(dto.Except) > deps.Config.Limits.MaxObjectsPerRequest {
		return nil, fmt.Errorf("%w: object count %d exceeds limit %d",
			ErrLimitExceeded, len(dto.Objects)+len(dto.Except), deps.Config.Limits.MaxObjectsPerRequest)
	}

	if err := validateSafeTokens("objects", dto.Objects); err != nil {
		return nil, err
	}

	if err := validateSafeTokens("except", dto.Except); err != nil {
		return nil, err
	}

	if err := validateSourcesLimit(dto.Sources); err != nil {
		return nil, err
	}

	if err := validateSafeHTTPName(dto.Name); err != nil {
		return nil, err
	}

	if len(dto.CustomFormat) > maxHTTPCustomFormatLen {
		return nil, &bgpsieve.ValidationError{
			Field:  "custom_format",
			Reason: fmt.Sprintf("exceeds maximum length of %d bytes", maxHTTPCustomFormatLen),
		}
	}

	match := dto.Match
	if match != "" {
		unescaped, mErr := format.UnescapeMatch(match)
		if mErr != nil {
			return nil, &bgpsieve.ValidationError{Field: "match", Err: mErr}
		}

		if err := validateSafeHTTPMatch(unescaped); err != nil {
			return nil, err
		}

		match = unescaped
	}

	isAdmin := isAdminAuthorized(r, deps.Config.Security.AdminToken)
	maxASNs := deps.Config.Limits.MaxASNsUnauth
	if isAdmin {
		maxASNs = 0
	}

	req := bgpsieve.Request{
		Compat:                   bgpsieve.Compat(strings.ToLower(strings.TrimSpace(dto.Compat))),
		Backend:                  backendName,
		Addr:                     backendAddr,
		Sources:                  dto.Sources,
		Vendor:                   normalizeVendorToken(dto.Vendor),
		Generation:               normalizeGenerationToken(dto.Generation),
		AddressFamily:            bgpsieve.AddressFamily(strings.ToLower(strings.TrimSpace(dto.AddressFamily))),
		Name:                     dto.Name,
		Objects:                  dto.Objects,
		Stoplist:                 dto.Except,
		ASNumber:                 asn.ASN(dto.ASNumber),
		ASDot:                    dto.ASDot,
		Sequence:                 dto.Sequence,
		Match:                    match,
		CustomFormat:             dto.CustomFormat,
		Aggregate:                dto.Aggregate,
		HyperAggregate:           dto.HyperAggregate,
		StripBogons:              dto.StripBogons,
		MaxPrefixes:              effectiveMaxPrefixes(dto.MaxPrefixes, deps.Config.Limits.MaxPrefixes),
		RefineLow:                dto.RefineLow,
		RefineHigh:               dto.RefineHigh,
		MaxLen:                   dto.MaxLength,
		MaxDepth:                 dto.MaxDepth,
		ASN32:                    dto.ASN32,
		AllowAS23456:             dto.AllowAS23456,
		AllowSpecialASNs:         dto.AllowSpecialASNs,
		ValidateASNs:             dto.ValidateASNs,
		Sequential:               isAdmin && dto.Sequential,
		FailOnMissing:            dto.FailOnMissing,
		NoDelete:                 dto.NoDelete,
		RPKIDropInvalid:          dto.RPKIDropInvalid,
		UnknownOriginPolicy:      bgpsieve.UnknownOriginPolicy(strings.ToLower(strings.TrimSpace(dto.UnknownOriginPolicy))),
		MaxExpandedRangePrefixes: deps.Config.Limits.MaxExpandedRangePrefixes,
		MaxASNs:                  maxASNs,
	}

	if dto.ASWidth != nil {
		req.ASWidth = *dto.ASWidth
		req.ASWidthSet = true
	}

	rpkiRev, rpkiErr := attachServerRPKITable(deps, &req)
	if rpkiErr != nil {
		return nil, rpkiErr
	}

	if valErr := req.Validate(deps.Registry); valErr != nil {
		return nil, valErr
	}

	return &endpointGenerateRequest{
		request:         req,
		rpkiRevision:    rpkiRev,
		accept:          r.Header.Get("Accept"),
		ifNoneMatch:     r.Header.Get("If-None-Match"),
		publicCacheable: r.Method == http.MethodGet,
	}, nil
}

func attachServerRPKITable(deps *ServerDeps, req *bgpsieve.Request) (uint64, error) {

	if !req.RPKIDropInvalid {
		return 0, nil
	}

	if deps.RPKIManager == nil || !deps.RPKIManager.Enabled() {
		return 0, &bgpsieve.ValidationError{
			Field:  "rpki_drop_invalid",
			Reason: "RPKI VRP dataset is not configured on this server",
		}
	}

	tbl, rev, err := deps.RPKIManager.Table()
	if err != nil {
		return 0, err
	}

	req.RPKITable = tbl
	return rev, nil
}

func normalizeVendorToken(raw string) bgpsieve.Vendor {

	s := strings.ToLower(strings.TrimSpace(raw))
	if strings.HasPrefix(s, "template:") {
		return bgpsieve.Vendor(s)
	}

	return bgpsieve.Vendor(strings.ReplaceAll(s, "_", "-"))
}

func normalizeGenerationToken(raw string) bgpsieve.Generation {
	return bgpsieve.Generation(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "_", "-"))
}

func normalizeQueryAF(raw string) string {

	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "4", "ipv4":
		return string(bgpsieve.IPv4)

	case "6", "ipv6":
		return string(bgpsieve.IPv6)

	case "x", "mixed":
		return string(bgpsieve.Mixed)

	default:
		return raw
	}
}

func parseQueryBool(raw string) bool {
	v, err := strconv.ParseBool(strings.TrimSpace(raw))
	return err == nil && v
}

func resolvedVendor(req *bgpsieve.Request) bgpsieve.Vendor {
	if req == nil || req.Vendor == "" {
		return bgpsieve.VendorCisco
	}

	return req.Vendor
}

func resolvedGeneration(req *bgpsieve.Request) bgpsieve.Generation {
	if req == nil || req.Generation == "" {
		return bgpsieve.GenPrefixList
	}

	return req.Generation
}

func resolvedAddressFamily(req *bgpsieve.Request) bgpsieve.AddressFamily {
	if req == nil || req.AddressFamily == "" {
		return bgpsieve.IPv4
	}

	return req.AddressFamily
}

func resolvedName(req *bgpsieve.Request) string {
	if req == nil || req.Name == "" {
		return format.DefaultName
	}

	return req.Name
}

func computeRequestETag(rawRevision string, rpkiRevision uint64, req *bgpsieve.Request, accept string) string {

	fmtOpts := req.FormatOptions()
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "rev=%s|cm=%s|v=%s|g=%s|af=%s|n=%s|a=%t|h=%t|b=%t|mp=%d|rl=%d|rh=%d|as=%d|a32=%t|aw=%d:%t|ad=%t|sq=%t|nd=%t|m=%s|cf=%s|pl=%t|rd=%t|uo=%s|rr=%d",
		rawRevision,
		req.Compat,
		resolvedVendor(req),
		resolvedGeneration(req),
		resolvedAddressFamily(req),
		resolvedName(req),
		req.Aggregate,
		req.HyperAggregate,
		req.StripBogons,
		req.MaxPrefixes,
		req.RefineLow,
		req.RefineHigh,
		fmtOpts.ASNumber,
		req.ASN32,
		req.ASWidth,
		req.ASWidthSet,
		req.ASDot,
		req.Sequence,
		req.NoDelete,
		req.Match,
		req.CustomFormat,
		prefersPlainText(accept),
		req.RPKIDropInvalid,
		req.UnknownOriginPolicy,
		rpkiRevision,
	)

	return `"` + hex.EncodeToString(h.Sum(nil)[:12]) + `"`
}

// effectiveMaxPrefixes caps a request's max_prefixes at the server's limit:
// zero, or a value above the limit, becomes the limit. A negative value is
// kept so validation rejects it.
func effectiveMaxPrefixes(requested, limit int) int {

	if limit > 0 && (requested == 0 || requested > limit) {
		return limit
	}

	return requested
}

func etagMatches(ifNoneMatch, etag string) bool {

	if strings.TrimSpace(ifNoneMatch) == "" || etag == "" {
		return false
	}

	if strings.TrimSpace(ifNoneMatch) == "*" {
		return true
	}

	for cand := range strings.SplitSeq(ifNoneMatch, ",") {
		cand = strings.TrimSpace(cand)
		cand = strings.TrimPrefix(cand, "W/")
		if cand == etag {
			return true
		}
	}

	return false
}

func prefersPlainText(accept string) bool {
	return strings.Contains(accept, "text/plain")
}

func toGenerateEnvelope(resp *endpointGenerateResponse, rendered string) GenerateResponse {

	req := &resp.request
	gen := resolvedGeneration(req)
	env := GenerateResponse{
		Vendor:        string(resolvedVendor(req)),
		Generation:    string(gen),
		Name:          resolvedName(req),
		AddressFamily: string(resolvedAddressFamily(req)),
		Config:        rendered,
	}

	if resp.result != nil {
		st := resp.result.Stats
		env.Stats = GenerateStatsDTO{
			IPv4Prefixes:       st.IPv4Prefixes,
			IPv6Prefixes:       st.IPv6Prefixes,
			BogonsStripped:     st.BogonsStripped,
			SuggestedMaxPrefix: st.SuggestedMaxPrefix,
			ASNs:               st.ASNs,
			IRRdQueries:        st.IRRdQueries,
			IRRdDurationMs:     st.IRRdDuration.Milliseconds(),
			CacheHit:           resp.cacheStatus == CacheStatusHit,
			RPKIValid:          st.RPKIValid,
			RPKINotFound:       st.RPKINotFound,
			RPKIDroppedInvalid: st.RPKIDroppedInvalid,
		}

		// Prefix entries are streamed by generateJSON, not collected here.
		if !gen.IsPrefixMode() && resp.result.ASNs != nil {
			env.ASNs = make([]uint32, 0, resp.result.ASNs.Len())
			for a := range resp.result.ASNs.All() {
				env.ASNs = append(env.ASNs, uint32(a))
			}
		}
	}

	return env
}

func toEntryDTO(prefix string, isAgg bool, low, hi uint8) GenerateEntryDTO {

	if !isAgg {
		return GenerateEntryDTO{Prefix: prefix, Exact: true}
	}

	return GenerateEntryDTO{
		Prefix:       prefix,
		Exact:        false,
		GreaterEqual: low,
		LessEqual:    hi,
	}
}

func isValidationErr(err error) bool {
	var valErr *bgpsieve.ValidationError
	return errors.As(err, &valErr)
}
