package irrd

// BatchRequest describes an ordered batch of IRRd wire commands to execute
// against a single IRRd backend and source list.
type BatchRequest struct {
	// Backend is the logical backend name used for politeness isolation,
	// metrics, and logging (defaults to Addr when empty).
	Backend string
	// Addr is the target IRRd server address ("host", "host:port", or "[::1]:port").
	Addr string
	// Sources is the ordered list of IRR database sources (sent via !s<sources>).
	// When empty, the server's default source set is queried.
	Sources []string
	// ExcludeSets lists IRR set names to exclude server-side via IRRd 4's !e
	// command for the duration of this batch. Exclusions are cleared before the
	// connection is returned to a [Pool] or reused.
	ExcludeSets []string
	// Commands is the ordered sequence of IRRd commands (without trailing newlines),
	// such as "!iAS-ELTEL,1" or "!gas20597".
	Commands []string
	// Sequential forces pipeline depth 1 (disabling pipelining, matching bgpq3 -T).
	Sequential bool
}
