package format

import (
	"fmt"
	"maps"
	"slices"
	"sync"
)

// Registry is a concurrency-safe catalog of [VendorSpec] entries keyed by [Vendor].
type Registry struct {
	mu    sync.RWMutex
	specs map[Vendor]VendorSpec
}

// NewRegistry returns an empty [Registry].
func NewRegistry() *Registry {
	return &Registry{
		specs: make(map[Vendor]VendorSpec),
	}
}

// DefaultRegistry returns a new [Registry] pre-populated with all 15 built-in
// bgpq3 and bgpq4 vendor dialects.
func DefaultRegistry() *Registry {

	reg := NewRegistry()
	builtins := []VendorSpec{
		ciscoSpec(),
		ciscoXRSpec(),
		juniperSpec(),
		jsonSpec(),
		birdSpec(),
		openBGPDSpec(),
		customFormatSpec(),
		nokiaSpec(),
		nokiaMDSpec(),
		nokiaSRLSpec(),
		huaweiSpec(),
		huaweiXPLSpec(),
		aristaSpec(),
		mikrotik6Spec(),
		mikrotik7Spec(),
	}

	for _, spec := range builtins {
		reg.specs[spec.Vendor] = spec
	}

	return reg
}

// Register adds spec to r, returning [ErrDuplicateVendor] if spec.Vendor is
// already registered, or [ErrUnsupportedVendor] if spec is nil, spec.Vendor is
// empty, or spec.Formatter is nil.
func (registry *Registry) Register(spec *VendorSpec) error {

	if spec == nil || spec.Vendor == "" {
		return fmt.Errorf("%w: empty vendor name", ErrUnsupportedVendor)
	}

	if spec.Formatter == nil {
		return fmt.Errorf("%w: nil formatter for vendor %q", ErrUnsupportedVendor, spec.Vendor)
	}

	registry.mu.Lock()
	defer registry.mu.Unlock()

	if _, exists := registry.specs[spec.Vendor]; exists {
		return fmt.Errorf("%w: %q", ErrDuplicateVendor, spec.Vendor)
	}

	registry.specs[spec.Vendor] = *spec
	return nil
}

// Lookup returns the [VendorSpec] registered under vendor.
func (registry *Registry) Lookup(vendor Vendor) (VendorSpec, bool) {

	registry.mu.RLock()
	defer registry.mu.RUnlock()
	spec, ok := registry.specs[vendor]
	return spec, ok
}

// List returns all registered [VendorSpec] values sorted ascending by [Vendor].
func (registry *Registry) List() []VendorSpec {

	registry.mu.RLock()
	out := make([]VendorSpec, 0, len(registry.specs))
	for _, spec := range registry.specs {
		out = append(out, spec)
	}

	registry.mu.RUnlock()

	slices.SortFunc(out, func(first, second VendorSpec) int {

		if first.Vendor < second.Vendor {
			return -1
		}

		if first.Vendor > second.Vendor {
			return 1
		}

		return 0
	})

	return out
}

// Clone returns an independent shallow copy of r so callers can register
// request-scoped or startup-loaded plugin vendors without mutating a shared
// registry.
func (registry *Registry) Clone() *Registry {

	registry.mu.RLock()
	defer registry.mu.RUnlock()

	cp := &Registry{
		specs: make(map[Vendor]VendorSpec, len(registry.specs)),
	}

	maps.Copy(cp.specs, registry.specs)
	return cp
}
