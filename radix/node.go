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

func (n *node) entry() Entry {

	return Entry{
		Prefix:       n.prefix,
		IsAggregate:  n.isAggregate,
		AggregateLow: n.aggregateLow,
		AggregateHi:  n.aggregateHi,
	}
}
