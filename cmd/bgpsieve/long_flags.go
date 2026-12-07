package main

type longFlags struct {
	hyper         *bool
	showHelp      *bool
	showVersion   *bool
	stripBogons   *bool
	maxPrefixes   *int
	maxASNs       *int
	failOnMissing *bool
	noDelete      *bool
	timeoutRaw    *string
	previousFile  *string
	templateDir   *string
	vendor        *string
	rpkiVRPs      *string
	rpkiSLURM     *string
	rpkiIRRSource *bool
	rpkiMaxAgeRaw *string
	rpkiMaxBytes  *string
	rpkiDropInv   *bool
	unknownOrigin *string
}
