package rpki

//nolint:tagliatelle // RFC 8416 SLURM JSON schema mandates camelCase keys.
type rawSLURMDoc struct {
	SLURMVersion            int                      `json:"slurmVersion"`
	ValidationOutputFilters rawSLURMValidationFilter `json:"validationOutputFilters"`
	LocallyAddedAssertions  rawSLURMAddedAssertions  `json:"locallyAddedAssertions"`
}
