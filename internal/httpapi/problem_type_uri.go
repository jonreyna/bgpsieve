package httpapi

// problemTypeBaseURI is the page that documents every RFC 9457 problem type
// bgpsieved returns. Each type is a heading in docs/problems.md, so a type URI
// opens that type's description.
const problemTypeBaseURI = "https://github.com/jonreyna/bgpsieve/blob/main/docs/problems.md#"

// problemTypeURI returns the RFC 9457 "type" URI for problemType, such as
// "rate_limited".
func problemTypeURI(problemType string) string { return problemTypeBaseURI + problemType }
