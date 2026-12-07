// Package irrd implements a context-aware, concurrency-safe Internet Routing
// Registry Daemon (IRRd) TCP protocol client, full-duplex bounded-window
// request pipeliner ([Pipeline]), source-aware LRU connection pool ([Pool]),
// and stdlib-only outbound politeness middleware ([QuerierMiddlewarePolite]).
//
// All request execution flows through the minimal 1-method [Querier] interface,
// while resource teardown uses [io.Closer] on concrete owners ([Client], [Pool]).
//
// Derived from bgpq3 by Alexandre Snarskii (http://snar.spb.ru/prog/bgpq3/).
package irrd
