package format

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/jonreyna/bgpsieve/radix"
)

type customTokenKind uint8

const (
	tokLiteral customTokenKind = iota + 1
	tokNetwork
	tokMaskLen
	tokAggLow
	tokAggHigh
	tokName
	tokMask
	tokInvMask
)

type customToken struct {
	kind customTokenKind
	text string
}

// CustomFormatter is a compiled, stateless [Interface] implementing bgpq3 and
// bgpq4's user-defined -F format string syntax (%n/%r, %l, %a, %A, %N, %m, %i,
// %%, \n, \t, \\).
//
// Compiling the pattern ahead of time via [CompileCustom] catches invalid
// format specifiers before any IRRd queries are executed and avoids C bgpq3's
// out-of-bounds read on short format strings.
type CustomFormatter struct {
	tokens        []customToken
	endsInNewline bool
}

const maxCustomFormatLen = 4096

// CompileCustom parses pattern into a reusable, concurrency-safe
// [CustomFormatter]. It returns [ErrInvalidFormat] if pattern exceeds 4096
// bytes or contains an unknown % specifier or a trailing incomplete % or \ escape.
func CompileCustom(pattern string) (*CustomFormatter, error) {

	if len(pattern) > maxCustomFormatLen {
		return nil, fmt.Errorf("%w: format length %d exceeds limit %d", ErrInvalidFormat, len(pattern), maxCustomFormatLen)
	}

	var (
		tokens []customToken
		lit    strings.Builder
	)

	flushLit := func() {
		if lit.Len() > 0 {
			tokens = append(tokens, customToken{kind: tokLiteral, text: lit.String()})
			lit.Reset()
		}
	}

	for i := 0; i < len(pattern); i++ {
		switch pattern[i] {
		case '%':
			if i+1 >= len(pattern) {
				return nil, fmt.Errorf("%w: trailing '%%' in %q", ErrInvalidFormat, pattern)
			}

			i++
			if err := parsePercentSpecifier(pattern, pattern[i], &lit, &tokens, flushLit); err != nil {
				return nil, err
			}

		case '\\':
			if i+1 >= len(pattern) {
				return nil, fmt.Errorf("%w: trailing '\\' in %q", ErrInvalidFormat, pattern)
			}

			i++
			lit.WriteByte(parseBackslashEscape(pattern[i]))

		default:
			lit.WriteByte(pattern[i])
		}
	}

	flushLit()

	endsInNewline := false
	if n := len(tokens); n > 0 && tokens[n-1].kind == tokLiteral {
		endsInNewline = strings.HasSuffix(tokens[n-1].text, "\n")
	}

	return &CustomFormatter{
		tokens:        tokens,
		endsInNewline: endsInNewline,
	}, nil
}

func parsePercentSpecifier(pattern string, spec byte, lit *strings.Builder, tokens *[]customToken, flushLit func()) error {

	switch spec {
	case '%':
		lit.WriteByte('%')

	case 'n', 'r':
		flushLit()
		*tokens = append(*tokens, customToken{kind: tokNetwork})

	case 'l':
		flushLit()
		*tokens = append(*tokens, customToken{kind: tokMaskLen})

	case 'a':
		flushLit()
		*tokens = append(*tokens, customToken{kind: tokAggLow})

	case 'A':
		flushLit()
		*tokens = append(*tokens, customToken{kind: tokAggHigh})

	case 'N':
		flushLit()
		*tokens = append(*tokens, customToken{kind: tokName})

	case 'm':
		flushLit()
		*tokens = append(*tokens, customToken{kind: tokMask})

	case 'i':
		flushLit()
		*tokens = append(*tokens, customToken{kind: tokInvMask})

	default:
		return fmt.Errorf("%w: unknown specifier %%%c in %q", ErrInvalidFormat, spec, pattern)
	}

	return nil
}

func parseBackslashEscape(esc byte) byte {

	switch esc {
	case 'n':
		return '\n'

	case 't':
		return '\t'

	case '\\':
		return '\\'

	default:
		return esc
	}
}

// Format implements [Interface], rendering all prefixes in res according to f's
// compiled pattern. Only [GenPrefixList] is supported.
func (f *CustomFormatter) Format(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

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

	if o.Generation != GenPrefixList {
		return fmt.Errorf("%w: custom format does not support %q", ErrUnsupportedGeneration, o.Generation)
	}

	ew := newErrWriter(w)
	writeTree := func(tree *radix.Tree) error {
		if tree == nil {
			return nil
		}

		for e := range tree.Entries() {
			if err := ctx.Err(); err != nil {
				return err
			}

			f.writeEntry(ew, e, o.Name)
		}

		return nil
	}

	if o.MixedAF {
		if err := writeTree(res.V4); err != nil {
			return err
		}

		if err := writeTree(res.V6); err != nil {
			return err
		}
	} else {
		if err := writeTree(res.primaryTree(o.IPv6)); err != nil {
			return err
		}
	}

	if !f.endsInNewline {
		ew.writeByte('\n')
	}

	return ew.flush()
}

func (f *CustomFormatter) writeEntry(ew *errWriter, e radix.Entry, name string) {

	for _, tok := range f.tokens {
		switch tok.kind {
		case tokLiteral:
			ew.writeString(tok.text)

		case tokNetwork:
			ew.writeString(e.Prefix.Addr().String())

		case tokMaskLen:
			ew.writeUint(uint64(e.Prefix.Bits())) //nolint:gosec // Prefix Bits is 0..128.

		case tokAggLow:
			aggLow := uint64(e.Prefix.Bits()) //nolint:gosec // Prefix Bits is 0..128.
			if e.IsAggregate && uint64(e.AggregateLow) > aggLow {
				aggLow = uint64(e.AggregateLow)
			}

			ew.writeUint(aggLow)

		case tokAggHigh:
			aggHi := uint64(e.Prefix.Bits()) //nolint:gosec // Prefix Bits is 0..128.
			if e.IsAggregate {
				aggHi = uint64(e.AggregateHi)
			}

			ew.writeUint(aggHi)

		case tokName:
			ew.writeString(name)

		case tokMask:
			ew.writeString(radix.PrefixMask(e.Prefix).String())

		case tokInvMask:
			ew.writeString(radix.PrefixInverseMask(e.Prefix).String())
		}
	}
}

func customFormatSpec() VendorSpec {

	return VendorSpec{
		Vendor:               VendorFormat,
		DisplayName:          "User-Defined Format (-F)",
		SupportedGenerations: []Generation{GenPrefixList},
		SupportsMixedAF:      true,
		Formatter: Func(func(ctx context.Context, w io.Writer, res *Result, opts *Options) error {

			o, err := normalizeOptions(opts)
			if err != nil {
				return err
			}

			cf, err := CompileCustom(o.CustomFormat)
			if err != nil {
				return err
			}

			return cf.Format(ctx, w, res, &o)
		}),
	}
}
