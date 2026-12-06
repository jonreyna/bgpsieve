package rpki

// ValidationResult carries the RFC 6811 [State] along with the covering VRPs
// and (when [Valid]) a matching VRP for diagnostics and --explain output.
type ValidationResult struct {
	// State is the RFC 6811 outcome ([NotFound], [Valid], or [Invalid]).
	State State
	// Covering lists all VRPs whose prefix covers the evaluated route, sorted
	// deterministically.
	Covering []VRP
	// Matched points to a covering VRP that validated the route when State == Valid.
	Matched *VRP
}
