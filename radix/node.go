package radix

import (
	"net/netip"
)

type node struct {
	prefix       netip.Prefix
	parent       *node
	left         *node
	right        *node
	son          *node
	aggregateLow uint8
	aggregateHi  uint8
	isGlue       bool
	isAggregate  bool
}

func (current *node) entry() Entry {

	return Entry{
		Prefix:       current.prefix,
		IsAggregate:  current.isAggregate,
		AggregateLow: current.aggregateLow,
		AggregateHi:  current.aggregateHi,
	}
}
