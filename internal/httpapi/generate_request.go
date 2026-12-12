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
	"net/url"
	"strconv"
	"strings"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/format"
	"github.com/jonreyna/bgpsieve/rpki"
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

func decodeGenerateRequest(deps *ServerDeps) func(context.Context, *http.Request) (any, error) {

	return func(_ context.Context, request *http.Request) (any, error) {

		limited := io.LimitReader(request.Body, maxJSONRequestBodyBytes+1)
		rawBody, err := io.ReadAll(limited)
		if err != nil {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: "failed to read request body"}
		}

		if len(rawBody) > maxJSONRequestBodyBytes {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: "request body exceeds 1 MiB limit"}
		}

		var dto GenerateRequest
		dec := json.NewDecoder(bytes.NewReader(rawBody))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&dto); err != nil {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: fmt.Sprintf("invalid JSON: %v", err)}
		}

		var trailing any
		if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
			return nil, &bgpsieve.ErrorValidation{Field: fieldBody, Reason: "unexpected trailing data after JSON payload"}
		}

		return buildEndpointRequest(deps, &dto, request, deps.RPKIStore.Table)
	}
}

func decodeConvenienceRequest(
	deps *ServerDeps,
	gen bgpsieve.Generation,
) func(context.Context, *http.Request) (any, error) {

	return func(_ context.Context, request *http.Request) (any, error) {

		query, queryErr := url.ParseQuery(request.URL.RawQuery)
		if queryErr != nil {
			return nil, &bgpsieve.ErrorValidation{Field: "query", Reason: "invalid query encoding"}
		}

		if err := validateQueryOptions(query); err != nil {
			return nil, err
		}
		vendor := strings.TrimSpace(request.PathValue("vendor"))
		obj := strings.TrimSpace(request.PathValue("object"))

		dto := GenerateRequest{
			Backend:             query.Get("backend"),
			Vendor:              vendor,
			Generation:          string(gen),
			AddressFamily:       normalizeQueryAF(query.Get("af")),
			Name:                query.Get("name"),
			Objects:             []string{obj},
			Aggregate:           parseQueryBool(query.Get("aggregate")),
			HyperAggregate:      parseQueryBool(query.Get("hyperaggregate")),
			StripBogons:         parseQueryBool(query.Get("strip_bogons")),
			ASN32:               parseQueryBool(query.Get("asn32")),
			ValidateASNs:        parseQueryBool(query.Get("validate_asns")),
			Match:               query.Get(fieldMatch),
			RPKIDropInvalid:     parseQueryBool(query.Get("rpki_drop_invalid")),
			UnknownOriginPolicy: query.Get("unknown_origin_policy"),
			FailOnMissing:       parseQueryBool(query.Get("fail_on_missing")),
			NoDelete:            parseQueryBool(query.Get("no_delete")),
		}

		if src := strings.TrimSpace(query.Get("sources")); src != "" {
			for s := range strings.SplitSeq(src, ",") {
				if s = strings.TrimSpace(s); s != "" {
					dto.Sources = append(dto.Sources, s)
				}
			}
		}

		if gen == bgpsieve.GenASPath && strings.EqualFold(strings.TrimSpace(query.Get("direction")), "out") {
			dto.Generation = string(bgpsieve.GenOASPath)
		}

		if err := parseConvenienceNumericParams(&dto, query); err != nil {
			return nil, err
		}

		return buildEndpointRequest(deps, &dto, request, deps.RPKIStore.Table)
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
			return &bgpsieve.ErrorValidation{Field: "as_number", Reason: fmt.Sprintf("invalid asn %q", raw)}
		}

		dto.ASNumber = uint32(a)
	}

	if raw := get(fieldMaxPrefixes); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return &bgpsieve.ErrorValidation{Field: fieldMaxPrefixes, Reason: "must be an integer"}
		}

		dto.MaxPrefixes = v
	}

	if raw := get("refine_low"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return &bgpsieve.ErrorValidation{Field: "refine_low", Reason: reasonByteRange}
		}

		dto.RefineLow = uint8(v)
	}

	if raw := get("refine_high"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return &bgpsieve.ErrorValidation{Field: "refine_high", Reason: reasonByteRange}
		}

		dto.RefineHigh = uint8(v)
	}

	if raw := get("max_length"); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 8)
		if err != nil {
			return &bgpsieve.ErrorValidation{Field: "max_length", Reason: reasonByteRange}
		}

		dto.MaxLength = uint8(v)
	}

	if raw := get("max_depth"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return &bgpsieve.ErrorValidation{Field: "max_depth", Reason: "must be an integer"}
		}

		dto.MaxDepth = v
	}

	return nil
}

func validateGenerateDTO(deps *ServerDeps, dto *GenerateRequest) (string, error) {

	if len(dto.Objects)+len(dto.Except) > deps.Config.Limits.MaxObjectsPerRequest {
		return "", fmt.Errorf("%w: object count %d exceeds limit %d",
			ErrLimitExceeded, len(dto.Objects)+len(dto.Except), deps.Config.Limits.MaxObjectsPerRequest)
	}

	if err := validateSafeTokens("objects", dto.Objects); err != nil {
		return "", err
	}

	if err := validateSafeTokens("except", dto.Except); err != nil {
		return "", err
	}

	if err := validateSourcesLimit(dto.Sources); err != nil {
		return "", err
	}

	if err := validateSafeHTTPName(dto.Name); err != nil {
		return "", err
	}

	if len(dto.CustomFormat) > maxHTTPCustomFormatLen {
		return "", &bgpsieve.ErrorValidation{
			Field:  "custom_format",
			Reason: fmt.Sprintf("exceeds maximum length of %d bytes", maxHTTPCustomFormatLen),
		}
	}

	match := dto.Match
	if match == "" {
		return "", nil
	}

	unescaped, mErr := format.UnescapeMatch(match)
	if mErr != nil {
		return "", &bgpsieve.ErrorValidation{Field: fieldMatch, Err: mErr}
	}

	if err := validateSafeHTTPMatch(unescaped); err != nil {
		return "", err
	}

	return unescaped, nil
}

func buildEndpointRequest(
	deps *ServerDeps,
	dto *GenerateRequest,
	request *http.Request,
	snapshot func() (*rpki.Table, string, error),
) (*endpointGenerateRequest, error) {

	backendName, backendAddr, err := resolveAllowlistedBackend(
		deps.Config.IRRd.Backends, deps.Config.IRRd.DefaultBackend, dto.Backend,
	)
	if err != nil {
		return nil, err
	}

	match, err := validateGenerateDTO(deps, dto)
	if err != nil {
		return nil, err
	}

	isAdmin := isAdminAuthorized(request, deps.Config.Security.AdminToken)
	req := buildBGPSieveRequest(deps, dto, backendName, backendAddr, match, isAdmin)

	rpkiRev, rpkiErr := attachServerRPKITable(deps, &req, snapshot)
	if rpkiErr != nil {
		return nil, rpkiErr
	}

	if valErr := req.Validate(deps.Registry); valErr != nil {
		return nil, valErr
	}

	return &endpointGenerateRequest{
		request:      req,
		rpkiRevision: rpkiRev, rendererVersion: deps.Version,
		accept: request.Header.Get("Accept"),
		method: request.Method, ifNoneMatch: strings.Join(request.Header.Values("If-None-Match"), ","),
		publicCacheable: (request.Method == http.MethodGet || request.Method == http.MethodHead) &&
			request.Header.Get("Authorization") == "" && !req.RPKIDropInvalid,
	}, nil
}

func buildBGPSieveRequest(
	deps *ServerDeps,
	dto *GenerateRequest,
	backendName, backendAddr, match string,
	isAdmin bool,
) bgpsieve.Request {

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

	return req
}

func attachServerRPKITable(
	deps *ServerDeps, req *bgpsieve.Request, snapshot func() (*rpki.Table, string, error),
) (string, error) {

	if !req.RPKIDropInvalid {
		return "", nil
	}

	if deps.RPKIStore == nil || !deps.RPKIStore.Enabled() {
		return "", &bgpsieve.ErrorValidation{
			Field:  "rpki_drop_invalid",
			Reason: "RPKI VRP dataset is not configured on this server",
		}
	}

	tbl, rev, err := snapshot()
	if err != nil {
		return "", err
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

func validateQueryOptions(query url.Values) error {

	for key, values := range query {
		if len(values) != 1 {
			return &bgpsieve.ErrorValidation{Field: key, Reason: "expected a single value"}
		}

		switch key {
		case "aggregate", "hyperaggregate", "strip_bogons", "asn32", "validate_asns",
			"rpki_drop_invalid", "fail_on_missing", "no_delete":
			if _, err := strconv.ParseBool(strings.TrimSpace(values[0])); err != nil {
				return &bgpsieve.ErrorValidation{Field: key, Reason: "expected a boolean"}
			}
		}
	}

	const canonical = "unknown_origin_policy"
	if query.Has("unknown_origin") {
		alias := strings.TrimSpace(query.Get("unknown_origin"))
		if query.Has(canonical) && !strings.EqualFold(strings.TrimSpace(query.Get(canonical)), alias) {
			return &bgpsieve.ErrorValidation{Field: canonical, Reason: "conflicts with unknown_origin"}
		}

		query.Set(canonical, alias)
	}

	return nil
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

func computeRequestETag(rawRevision string, selection *endpointGenerateRequest, accept string) string {

	req := &selection.request

	fmtOpts := req.FormatOptions()
	handler := sha256.New()
	//nolint:errcheck // sha256 hash.Write never fails
	_, _ = fmt.Fprintf(
		handler,
		"rev=%s|cm=%s|v=%s|g=%s|af=%s|n=%q|a=%t|h=%t|b=%t|mp=%d|rl=%d|rh=%d|as=%d|"+
			"a32=%t|aw=%d:%t|ad=%t|sq=%t|nd=%t|m=%q|cf=%q|pl=%t|rd=%t|uo=%s|rr=%s|renderer=%q|strict=%t",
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
		selection.rpkiRevision, selection.rendererVersion, req.FailOnMissing,
	)

	return `W/"` + hex.EncodeToString(handler.Sum(nil)[:12]) + `"`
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
		if cand == strings.TrimPrefix(etag, "W/") {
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
		state := resp.result.Stats
		env.Stats = GenerateStatsDTO{
			IPv4Prefixes:        state.IPv4Prefixes,
			IPv6Prefixes:        state.IPv6Prefixes,
			BogonsStripped:      state.BogonsStripped,
			SuggestedMaxPrefix:  state.SuggestedMaxPrefix,
			ASNs:                state.ASNs,
			IRRdQueries:         state.IRRdQueries,
			IRRdDurationMs:      state.IRRdDuration.Milliseconds(),
			CacheHit:            resp.cacheStatus == CacheStatusHit,
			UnknownOriginPolicy: string(state.UnknownOriginPolicy), RPKIValid: state.RPKIValid,
			RPKINotFound:       state.RPKINotFound,
			RPKIDroppedInvalid: state.RPKIDroppedInvalid,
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

func toEntryDTO(prefix string, isAgg bool, low, high uint8) GenerateEntryDTO {

	if !isAgg {
		return GenerateEntryDTO{Prefix: prefix, Exact: true}
	}

	return GenerateEntryDTO{
		Prefix:       prefix,
		Exact:        false,
		GreaterEqual: low,
		LessEqual:    high,
	}
}

func isValidationErr(err error) bool {
	var valErr *bgpsieve.ErrorValidation
	return errors.As(err, &valErr)
}
