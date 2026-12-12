package bgpsieve

import "fmt"

// ErrorValidation describes a request configuration error detected by
// [Request.Validate].
type ErrorValidation struct {
	// Field identifies the invalid request field or option name.
	Field string
	// Reason is a human-readable explanation of why the field is invalid.
	Reason string
	// Err optionally wraps an underlying sentinel error.
	Err error
}

// Error implements the error interface.
func (validationErr *ErrorValidation) Error() string {

	if validationErr.Err != nil {
		if validationErr.Reason != "" {
			return fmt.Sprintf("invalid %s: %s: %v", validationErr.Field, validationErr.Reason, validationErr.Err)
		}

		return fmt.Sprintf("invalid %s: %v", validationErr.Field, validationErr.Err)
	}

	return fmt.Sprintf("invalid %s: %s", validationErr.Field, validationErr.Reason)
}

// Unwrap returns the underlying error wrapped by e, if any.
func (validationErr *ErrorValidation) Unwrap() error {
	return validationErr.Err
}

const (
	// FieldAddressFamily identifies the address_family option in a validation error.
	FieldAddressFamily = "address_family"
	// FieldAggregate identifies the aggregate option in a validation error.
	FieldAggregate = "aggregate"
	// FieldASNumber identifies the as_number option in a validation error.
	FieldASNumber = "as_number"
	// FieldASWidth identifies the as_width option in a validation error.
	FieldASWidth = "as_width"
	// FieldASDot identifies the asdot option in a validation error.
	FieldASDot = "asdot"
	// FieldCompat identifies the compat option in a validation error.
	FieldCompat = "compat"
	// FieldCustomFormat identifies the custom_format option in a validation error.
	FieldCustomFormat = "custom_format"
	// FieldGeneration identifies the generation option in a validation error.
	FieldGeneration = "generation"
	// FieldHyperAggregate identifies the hyperaggregate option in a validation error.
	FieldHyperAggregate = "hyperaggregate"
	// FieldMatch identifies the match option in a validation error.
	FieldMatch = "match"
	// FieldMaxASNs identifies the max_asns option in a validation error.
	FieldMaxASNs = "max_asns"
	// FieldMaxDepth identifies the max_depth option in a validation error.
	FieldMaxDepth = "max_depth"
	// FieldMaxExpandedRangePrefixes identifies the max_expanded_range_prefixes option in a validation error.
	FieldMaxExpandedRangePrefixes = "max_expanded_range_prefixes"
	// FieldMaxLength identifies the max_length option in a validation error.
	FieldMaxLength = "max_length"
	// FieldMaxPrefixes identifies the max_prefixes option in a validation error.
	FieldMaxPrefixes = "max_prefixes"
	// FieldName identifies the name option in a validation error.
	FieldName = "name"
	// FieldObjects identifies the objects option in a validation error.
	FieldObjects = "objects"
	// FieldRefine identifies the refine option in a validation error.
	FieldRefine = "refine"
	// FieldRefineLow identifies the refine_low option in a validation error.
	FieldRefineLow = "refine_low"
	// FieldRPKIDropInvalid identifies the rpki_drop_invalid option in a validation error.
	FieldRPKIDropInvalid = "rpki_drop_invalid"
	// FieldSequence identifies the sequence option in a validation error.
	FieldSequence = "sequence"
	// FieldUnknownOriginPolicy identifies the unknown_origin_policy option in a validation error.
	FieldUnknownOriginPolicy = "unknown_origin_policy"
	// FieldValidateASNs identifies the validate_asns option in a validation error.
	FieldValidateASNs = "validate_asns"
	// FieldVendor identifies the vendor option in a validation error.
	FieldVendor = "vendor"
)
