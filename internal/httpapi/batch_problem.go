package httpapi

// BatchProblem describes an RFC 9457 error scoped to a single batch item.
type BatchProblem struct {
	// Type is the problem type URI, a link to its section in docs/problems.md.
	Type string `json:"type"`
	// Title is the HTTP status phrase for Status.
	Title string `json:"title"`
	// Status is the equivalent HTTP status code for this item failure.
	Status int `json:"status"`
	// Detail explains why the item failed.
	Detail string `json:"detail"`
}
