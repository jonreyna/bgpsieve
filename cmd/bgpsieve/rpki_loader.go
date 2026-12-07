package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/rpki"
)

type rpkiCLIConfig struct {
	vrpsSource    string
	slurmPath     string
	useIRRSource  bool
	maxAge        time.Duration
	maxBytes      int64
	dropInvalid   bool
	unknownPolicy bgpsieve.UnknownOriginPolicy
}

func loadStaticRPKITable(ctx context.Context, rc *rpkiCLIConfig) (*rpki.Table, error) {

	if rc == nil || rc.vrpsSource == "" {
		return nil, errors.New("rpki: VRP source path or URL is required")
	}

	opts := &rpki.LoadOptions{
		MaxAge:   rc.maxAge,
		MaxBytes: rc.maxBytes,
		Source:   rc.vrpsSource,
	}

	var (
		tbl *rpki.Table
		err error
	)

	if isHTTPURL(rc.vrpsSource) {
		tbl, err = loadVRPsFromURL(ctx, rc.vrpsSource, opts)
	} else {
		tbl, err = rpki.LoadFile(ctx, rc.vrpsSource, opts)
	}

	if err != nil {
		return nil, err
	}

	return applyOptionalSLURM(ctx, tbl, rc)
}

func loadVRPsFromURL(ctx context.Context, rawURL string, opts *rpki.LoadOptions) (tbl *rpki.Table, err error) {

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("invalid --rpki-vrps URL %q", rawURL)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), http.NoBody) //nolint:gosec,nolintlint // G704: the CLI fetches the operator's --rpki-vrps URL; gosec flags it on some runs only.
	if err != nil {
		return nil, fmt.Errorf("invalid --rpki-vrps URL %q: %w", rawURL, err)
	}

	req.Header.Set("User-Agent", "bgpsieve/"+version)
	client := &http.Client{Timeout: 60 * time.Second}

	resp, err := client.Do(req) //nolint:gosec,nolintlint // G704: the CLI fetches the operator's --rpki-vrps URL; gosec flags it on some runs only.
	if err != nil {
		return nil, fmt.Errorf("fetch VRP URL %q: %w", rawURL, err)
	}

	defer func() {
		if closeErr := resp.Body.Close(); closeErr != nil && err == nil {
			err = fmt.Errorf("close VRP URL response %q: %w", rawURL, closeErr)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch VRP URL %q: unexpected HTTP status %d", rawURL, resp.StatusCode)
	}

	if lastModified, parseErr := http.ParseTime(resp.Header.Get("Last-Modified")); parseErr == nil {
		opts.FallbackTimestamp = lastModified
	}

	return rpki.LoadJSON(resp.Body, opts)
}

func applyOptionalSLURM(ctx context.Context, tbl *rpki.Table, rc *rpkiCLIConfig) (*rpki.Table, error) {

	if rc.slurmPath == "" {
		return tbl, nil
	}

	s, err := rpki.LoadSLURMFile(ctx, rc.slurmPath, rc.maxBytes)
	if err != nil {
		return nil, err
	}

	return rpki.ApplySLURM(tbl, s), nil
}

func isHTTPURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func newIRRdRPKIGenerator(
	exp bgpsieve.Expander,
	xform bgpsieve.Transformer,
	rend bgpsieve.Renderer,
	q irrd.Querier,
	rc *rpkiCLIConfig,
	stderr io.Writer,
) bgpsieve.Generator {

	return bgpsieve.GeneratorFunc(func(ctx context.Context, req *bgpsieve.Request, w io.Writer) (*bgpsieve.Result, error) {
		raw, err := exp.Expand(ctx, req.ExpandRequest())
		if err != nil {
			return nil, err
		}

		prefixes := collectRawPrefixes(raw)
		tbl, err := rpki.LoadFromIRRd(ctx, q, req.Backend, req.Addr, prefixes)
		if err != nil {
			return nil, err
		}

		warnMalformedVRPs(stderr, tbl)

		tbl, err = applyOptionalSLURM(ctx, tbl, rc)
		if err != nil {
			return nil, err
		}

		reqCopy := *req
		reqCopy.RPKITable = tbl

		res, err := xform.Transform(ctx, raw, reqCopy.TransformOptions())
		if err != nil {
			return nil, err
		}

		if err := reqCopy.CheckMissing(raw, res); err != nil {
			return nil, err
		}

		vendor := reqCopy.Vendor
		if vendor == "" {
			vendor = bgpsieve.VendorCisco
		}

		if err := rend.Render(ctx, w, res, vendor, reqCopy.FormatOptions()); err != nil {
			return nil, err
		}

		return res, nil
	})
}

func collectRawPrefixes(raw *bgpsieve.RawResult) []netip.Prefix {

	if raw == nil {
		return nil
	}

	var out []netip.Prefix
	if raw.V4 != nil {
		for e := range raw.V4.Entries() {
			out = append(out, e.Prefix)
		}
	}

	if raw.V6 != nil {
		for e := range raw.V6.Entries() {
			out = append(out, e.Prefix)
		}
	}

	return out
}
