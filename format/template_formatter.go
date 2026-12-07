package format

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/template"

	"github.com/jonreyna/bgpsieve/asn"
	"github.com/jonreyna/bgpsieve/radix"
)

// DefaultMaxTemplateOutputBytes is the default output byte ceiling enforced by
// [TemplateFormatter] (64 MiB) to guard against runaway template loops.
const DefaultMaxTemplateOutputBytes int64 = 64 << 20

// TemplateFormatter renders a [Result] using a pre-parsed Go [text/template]
// loaded from an operator-controlled startup template file.
type TemplateFormatter struct {
	tmpl           *template.Template
	maxOutputBytes int64
}

// NewTemplateFormatter compiles src into a concurrency-safe [TemplateFormatter]
// with name and safe helper functions (ip, bits, mask, invMask, asdot, asplain,
// ranges, upper, lower, join). When maxOutputBytes <= 0,
// [DefaultMaxTemplateOutputBytes] is used.
func NewTemplateFormatter(name, src string, maxOutputBytes int64) (*TemplateFormatter, error) {

	if !isValidTemplateStem(name) {
		return nil, fmt.Errorf("%w: invalid template name %q", ErrInvalidTemplate, name)
	}

	tmpl, err := template.New(name).
		Option("missingkey=error").
		Funcs(templateFuncs()).
		Parse(src)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalidTemplate, name, err)
	}

	limit := maxOutputBytes
	if limit <= 0 {
		limit = DefaultMaxTemplateOutputBytes
	}

	return &TemplateFormatter{
		tmpl:           tmpl,
		maxOutputBytes: limit,
	}, nil
}

// Format implements [Interface], executing the compiled template against
// [TemplateData] while enforcing the configured maximum output byte limit and
// honoring ctx cancellation.
func (f *TemplateFormatter) Format(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

	if err := ctx.Err(); err != nil {
		return err
	}

	if res == nil {
		return ErrNilResult
	}

	o, err := normalizeOptions(opts)
	if err != nil {
		return err
	}

	data := buildTemplateData(res, &o)
	lw := &limitedWriter{
		w:         w,
		remaining: f.maxOutputBytes,
		done:      ctx.Done(),
		ctxErr:    ctx.Err,
	}

	if err := f.tmpl.Execute(lw, data); err != nil {
		if lw.exceeded {
			return fmt.Errorf("%w: limit %d bytes", ErrOutputLimitExceeded, f.maxOutputBytes)
		}

		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}

		return err
	}

	return nil
}

const maxTemplateFileBytes = 1 << 20 // 1 MiB cap on template source file size

// LoadTemplateFile reads and compiles a single regular .tmpl plugin file and
// returns a [VendorSpec] registered under Vendor("template:" + stem).
// Symlinks, FIFOs, and non-regular files are rejected to prevent traversal or startup hangs.
func LoadTemplateFile(path string) (VendorSpec, error) {

	clean := filepath.Clean(path)
	base := filepath.Base(clean)
	if !strings.HasSuffix(base, ".tmpl") {
		return VendorSpec{}, fmt.Errorf("%w: %q must have .tmpl extension", ErrInvalidTemplate, base)
	}

	stem := strings.TrimSuffix(base, ".tmpl")
	if !isValidTemplateStem(stem) {
		return VendorSpec{}, fmt.Errorf("%w: invalid template filename %q", ErrInvalidTemplate, base)
	}

	info, err := os.Lstat(clean)
	if err != nil {
		return VendorSpec{}, fmt.Errorf("%w: stat %s: %w", ErrInvalidTemplate, base, err)
	}

	if !info.Mode().IsRegular() {
		return VendorSpec{}, fmt.Errorf("%w: %q must be a regular file", ErrInvalidTemplate, base)
	}

	f, err := os.Open(clean)
	if err != nil {
		return VendorSpec{}, fmt.Errorf("%w: open %s: %w", ErrInvalidTemplate, base, err)
	}

	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			return
		}
	}()

	raw, err := io.ReadAll(io.LimitReader(f, maxTemplateFileBytes+1))
	if err != nil {
		return VendorSpec{}, fmt.Errorf("%w: read %s: %w", ErrInvalidTemplate, base, err)
	}

	if len(raw) > maxTemplateFileBytes {
		return VendorSpec{}, fmt.Errorf("%w: %q exceeds %d byte source limit", ErrInvalidTemplate, base, maxTemplateFileBytes)
	}

	tf, err := NewTemplateFormatter(stem, string(raw), DefaultMaxTemplateOutputBytes)
	if err != nil {
		return VendorSpec{}, err
	}

	return VendorSpec{
		Vendor:      Vendor("template:" + stem),
		DisplayName: "Template (" + stem + ")",
		SupportedGenerations: []Generation{
			GenPrefixList,
			GenEACL,
			GenRouteFilterList,
			GenASPath,
			GenOASPath,
			GenASSet,
			GenASList,
		},
		SupportsMixedAF:     true,
		SupportsAggregation: generationFlags(GenPrefixList, GenEACL, GenRouteFilterList),
		SupportsRefine:      generationFlags(GenPrefixList, GenEACL, GenRouteFilterList),
		SupportsZeroASPath:  true,
		SupportsIPv6EACL:    true,
		Formatter:           tf,
	}, nil
}

// LoadTemplateDir reads all regular *.tmpl files directly inside dir (ignoring
// subdirectories and non-.tmpl files) and returns their compiled [VendorSpec]
// entries in deterministic alphabetical order.
func LoadTemplateDir(dir string) ([]VendorSpec, error) {

	cleanDir := filepath.Clean(dir)
	entries, err := os.ReadDir(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("%w: read template dir %q: %w", ErrInvalidTemplate, cleanDir, err)
	}

	var names []string
	for _, de := range entries {
		if de.IsDir() {
			continue
		}

		name := de.Name()
		if strings.HasSuffix(name, ".tmpl") {
			names = append(names, name)
		}
	}

	slices.Sort(names)

	specs := make([]VendorSpec, 0, len(names))
	for _, name := range names {
		spec, loadErr := LoadTemplateFile(filepath.Join(cleanDir, name))
		if loadErr != nil {
			return nil, loadErr
		}

		specs = append(specs, spec)
	}

	return specs, nil
}

type limitedWriter struct {
	w         io.Writer
	remaining int64
	exceeded  bool
	done      <-chan struct{}
	ctxErr    func() error
}

func (l *limitedWriter) Write(p []byte) (int, error) {

	select {
	case <-l.done:
		return 0, l.ctxErr()
	default:
	}

	if int64(len(p)) > l.remaining {
		l.exceeded = true
		return 0, ErrOutputLimitExceeded
	}

	n, err := l.w.Write(p)
	l.remaining -= int64(n)
	return n, err
}

func buildTemplateData(res *Result, o *Options) TemplateData {

	data := TemplateData{
		Name:       o.Name,
		Generation: o.Generation,
		IPv6:       o.IPv6,
		MixedAF:    o.MixedAF,
		ASNumber:   o.ASNumber,
		ASWidth:    o.ASWidth,
		Match:      o.Match,
	}

	if res.V4 != nil {
		data.V4Entries = make([]radix.Entry, 0, res.V4.Len())
		for e := range res.V4.Entries() {
			data.V4Entries = append(data.V4Entries, e)
		}
	}

	if res.V6 != nil {
		data.V6Entries = make([]radix.Entry, 0, res.V6.Len())
		for e := range res.V6.Entries() {
			data.V6Entries = append(data.V6Entries, e)
		}
	}

	switch {
	case o.MixedAF:
		data.Entries = make([]radix.Entry, 0, len(data.V4Entries)+len(data.V6Entries))
		data.Entries = append(data.Entries, data.V4Entries...)
		data.Entries = append(data.Entries, data.V6Entries...)

	case o.IPv6:
		data.Entries = data.V6Entries

	default:
		data.Entries = data.V4Entries
	}

	if res.ASNs != nil {
		data.ASNs = make([]asn.ASN, 0, res.ASNs.Len())
		for a := range res.ASNs.All() {
			data.ASNs = append(data.ASNs, a)
		}
	}

	return data
}

func templateFuncs() template.FuncMap {

	return template.FuncMap{
		"ip": func(p netip.Prefix) string {
			return p.Addr().String()
		},
		"bits": func(p netip.Prefix) int {
			return p.Bits()
		},
		"mask": func(p netip.Prefix) string {
			return radix.PrefixMask(p).String()
		},
		"invMask": func(p netip.Prefix) string {
			return radix.PrefixInverseMask(p).String()
		},
		"asdot": func(a asn.ASN) string {
			return a.FormatAsdot()
		},
		"asplain": func(a asn.ASN) string {
			return a.FormatAsplain()
		},
		"ranges": func(asns []asn.ASN) []ASNRange {
			return CollapseASNRanges(slices.Values(asns))
		},
		"upper": strings.ToUpper,
		"lower": strings.ToLower,
		"join":  strings.Join,
	}
}

func isValidTemplateStem(stem string) bool {

	if stem == "" {
		return false
	}

	for i := range len(stem) {
		c := stem[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLower && !isDigit {
			return false
		}

		if !isLower && !isDigit && c != '-' && c != '_' {
			return false
		}
	}

	return true
}
