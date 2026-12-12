package bgpsieve

import (
	"context"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/jonreyna/bgpsieve/format"
)

// Generator executes the full BGP policy generation workflow: request
// validation, IRR expansion, prefix transformation, and vendor rendering.
type Generator interface {
	// Generate validates req, expands and transforms its IRR objects, streams
	// the rendered vendor output to w, and returns the transformed [Result].
	Generate(ctx context.Context, req *Request, w io.Writer) (*Result, error)
}

// GeneratorChain composes an outer-to-inner chain of [GeneratorMiddleware]
// decorators into a single middleware.
func GeneratorChain(outer GeneratorMiddleware, others ...GeneratorMiddleware) GeneratorMiddleware {

	return func(next Generator) Generator {

		for _, mw := range slices.Backward(others) {
			next = mw(next)
		}

		return outer(next)
	}
}

// NewGenerator composes exp, xform, and rend into an end-to-end [GeneratorFunc].
// When xform is nil, [DefaultTransformer] is used; when reg is nil,
// [format.DefaultRegistry] is used for request validation and default rendering.
func NewGenerator(exp Expander, xform Transformer, rend Renderer, reg *format.Registry) GeneratorFunc {

	if reg == nil {
		reg = format.DefaultRegistry()
	}

	if xform == nil {
		xform = DefaultTransformer()
	}

	if rend == nil {
		rend = NewRenderer(reg)
	}

	return GeneratorFunc(func(ctx context.Context, req *Request, writer io.Writer) (*Result, error) {

		if req == nil {
			return nil, ErrNilRequest
		}

		if writer == nil {
			return nil, ErrNilWriter
		}

		if exp == nil {
			return nil, ErrNilExpander
		}

		if err := req.Validate(reg); err != nil {
			return nil, err
		}

		raw, err := exp.Expand(ctx, req.ExpandRequest())
		if err != nil {
			return nil, err
		}

		res, err := xform.Transform(ctx, raw, req.TransformOptions())
		if err != nil {
			return nil, err
		}

		if err := req.CheckMissing(raw, res); err != nil {
			return nil, err
		}

		if err := rend.Render(ctx, writer, res, req.effectiveVendor(), req.FormatOptions()); err != nil {
			return nil, err
		}

		return res, nil
	})
}

// CheckMissing verifies that req produced a non-empty result without missing
// root IRR objects when [Request.FailOnMissing] is enabled. It returns
// [ErrAllInvalid] when RPKI pruning emptied the result, [ErrObjectMissing] on
// any other violation, and nil when FailOnMissing is false.
func (request *Request) CheckMissing(raw *RawResult, res *Result) error {

	if request == nil || !request.FailOnMissing {
		return nil
	}

	if raw != nil && len(raw.MissingObjects) > 0 {
		return fmt.Errorf("%w: %s", ErrObjectMissing, strings.Join(raw.MissingObjects, ", "))
	}

	if request.effectiveGeneration().IsPrefixMode() {
		v4Empty := res == nil || res.V4 == nil || res.V4.Len() == 0
		v6Empty := res == nil || res.V6 == nil || res.V6.Len() == 0
		switch {
		case !v4Empty || !v6Empty:
			return nil

		case res != nil && res.Stats.RPKIDroppedInvalid > 0:
			return fmt.Errorf("%w: RPKI pruning dropped all %d prefixes", ErrAllInvalid, res.Stats.RPKIDroppedInvalid)

		default:
			return fmt.Errorf("%w: expanded to zero prefixes", ErrObjectMissing)
		}
	}

	if res == nil || res.ASNs == nil || res.ASNs.Len() == 0 {
		return fmt.Errorf("%w: expanded to zero ASNs", ErrObjectMissing)
	}

	return nil
}
