package rpki

type rawSLURMDoc struct {
	SLURMVersion            int                      `json:"slurmVersion"`
	ValidationOutputFilters rawSLURMValidationFilter `json:"validationOutputFilters"`
	LocallyAddedAssertions  rawSLURMAddedAssertions  `json:"locallyAddedAssertions"`
}
