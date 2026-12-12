package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/jonreyna/bgpsieve"
	"github.com/jonreyna/bgpsieve/irrd"
	"github.com/jonreyna/bgpsieve/rpki"
)

const vrpHTTPTimeout = 60 * time.Second

func loadStaticRPKITable(ctx context.Context, record *rpkiCLIConfig) (*rpki.Table, error) {

	if record == nil || record.vrpsSource == "" {
		return nil, fmt.Errorf("%w: rpki VRP source path or URL is required", errInvalidVRPSource)
	}

	opts := &rpki.LoadOptions{
		MaxAge:   record.maxAge,
		MaxBytes: record.maxBytes,
		Source:   "local file",
	}

	var (
		tbl *rpki.Table
		err error
	)

	if isHTTPURL(record.vrpsSource) {
		tbl, err = loadVRPsFromURL(ctx, record.vrpsSource, opts)
	} else {
		tbl, err = rpki.LoadFile(ctx, record.vrpsSource, opts)
	}

	if err != nil {
		return nil, validatorInputError(err)
	}

	return applyOptionalSLURM(ctx, tbl, record)
}

func loadVRPsFromURL(ctx context.Context, rawURL string, opts *rpki.LoadOptions) (*rpki.Table, error) {

	parsed, err := url.Parse(rawURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return nil, fmt.Errorf("%w: invalid --rpki-vrps URL", errInvalidVRPSource)
	}

	//nolint:gosec,nolintlint // G704: the CLI fetches the operator's --rpki-vrps URL; gosec flags it on some runs only.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), http.NoBody)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid --rpki-vrps URL", errInvalidVRPSource)
	}

	opts.Source = parsed.Scheme + " source"
	req.Header.Set("User-Agent", "bgpsieve/"+version)
	client := &http.Client{Timeout: vrpHTTPTimeout}

	//nolint:gosec,nolintlint // G704: the CLI fetches the operator's --rpki-vrps URL; gosec flags it on some runs only.
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("fetch VRP URL: %w", errInvalidVRPSource)
	}

	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close() //nolint:errcheck,gosec // G104: returning HTTP status error
		return nil, fmt.Errorf(
			"fetch VRP URL (%w): unexpected HTTP status %d", errUnexpectedStatus, resp.StatusCode,
		)
	}

	if lastModified, parseErr := http.ParseTime(resp.Header.Get("Last-Modified")); parseErr == nil {
		opts.FallbackTimestamp = lastModified
	}

	table, loadErr := rpki.LoadJSON(resp.Body, opts)
	closeErr := resp.Body.Close()
	if loadErr != nil {
		return nil, loadErr
	}

	if closeErr != nil {
		return nil, fmt.Errorf("close VRP response: %w", errInvalidVRPSource)
	}

	return table, nil
}

func applyOptionalSLURM(ctx context.Context, tbl *rpki.Table, record *rpkiCLIConfig) (*rpki.Table, error) {

	if record.slurmPath == "" {
		return tbl, nil
	}

	s, err := rpki.LoadSLURMFile(ctx, record.slurmPath, record.maxBytes)
	if err != nil {
		return nil, validatorInputError(err)
	}

	return rpki.ApplySLURM(tbl, s), nil
}

// Retain the underlying reason for a file failure without printing paths.
func validatorInputError(err error) error {
	if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
		return fmt.Errorf("read local validator input: %w", pathErr.Err)
	}
	return err
}

func isHTTPURL(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	return strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")
}

func newIRRdRPKIGenerator(
	exp bgpsieve.Expander,
	xform bgpsieve.Transformer,
	rend bgpsieve.Renderer,
	querier irrd.Querier,
	record *rpkiCLIConfig,
	stderr io.Writer,
) bgpsieve.GeneratorFunc {

	return bgpsieve.GeneratorFunc(func(
		ctx context.Context,
		req *bgpsieve.Request,
		writer io.Writer,
	) (*bgpsieve.Result, error) {

		ctx = irrd.WithWorkBudget(ctx)
		raw, err := exp.Expand(ctx, req.ExpandRequest())
		if err != nil {
			return nil, err
		}

		prefixes := collectRawPrefixes(raw)
		tbl, err := rpki.LoadFromIRRd(ctx, querier, rpki.IRRdOptions{
			Backend: req.Backend, Addr: req.Addr, Prefixes: prefixes,
		})
		if err != nil {
			return nil, err
		}

		warnMalformedVRPs(stderr, tbl)

		tbl, err = applyOptionalSLURM(ctx, tbl, record)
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

		if err := rend.Render(ctx, writer, res, vendor, reqCopy.FormatOptions()); err != nil {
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
