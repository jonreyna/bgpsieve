// Package irrdtest provides a deterministic, in-process mock IRRd TCP server
// ([Server]) with multi-source fixture shadowing, wire query recording, and
// configurable adversarial fault injection ([FaultConfig]) for testing IRRd
// clients, expanders, and differential C-oracle suites without external network
// dependencies.
package irrdtest
