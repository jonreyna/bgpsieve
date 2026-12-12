# bgpsieve Architecture

This document describes the internal protocol mechanics, radix tree transformations, and minimal interface boundaries of `bgpsieve` (derived from `bgpq3` by Alexandre Snarskii).

## 1. IRRd Pipelined Protocol Sequence (`irrd` & `expand`)

`expand.Engine` issues persistent TCP port-43 IRRd queries through a 1-method `irrd.Querier`. When pipelining is enabled (default), `irrd.Pipeline` separates writing and reading into bounded full-duplex windows so multi-thousand-ASN expansions complete 10–30× faster than sequential mode (`-T`).

```mermaid
sequenceDiagram
    participant E as expand.Engine
    participant W as irrd.Pipeline Writer
    participant R as irrd.Pipeline Reader
    participant S as IRRd Server (:43)

    E->>S: TCP Dial (optional -I local bind + best-effort SO_SNDBUF)
    E->>S: "!!\n" (enter persistent mode)
    opt Sources specified (-S)
        E->>S: "!sRIPE,APNIC,RADB\n"
        S-->>E: "C\n"
    end
    opt Identify enabled
        E->>S: "!nbgpsieve/1.0.0 (+https://github.com/jonreyna/bgpsieve)\n"
        S-->>E: "C\n"
    end

    alt Unlimited depth and no EXCEPT stoplist
        E->>W: "!iAS-ELTEL,1\n"
        W->>S: Write command
        S-->>R: "A<len>\nAS20597 AS34102 ...\nC\n"
        R-->>E: Populate asn.Set
    else MaxDepth (-L) or Stoplist (EXCEPT)
        loop BFS waves until depth == MaxDepth
            E->>W: Pipelined "!i<member-set>\n" batch
            W->>S: Flush batch
            S-->>R: Ordered "A<len>\n...\nC\n" / "D\n"
            R-->>E: Enqueue unvisited non-stoplist sub-sets + add ASNs
        end
    end

    opt Prefix generation or -w ASN validation
        E->>W: Pipelined "!gas<asn>\n" and/or "!6as<asn>\n"
        W->>S: Flush bounded window
        S-->>R: Ordered "A<len>\n<prefixes>\nC\n" or "C\n"/"D\n"
        R-->>E: Insert into radix.Tree (or Delete ASN if -w and C/D)
    end

    E->>S: "!q\n" (or return to irrd.Pool)
```

### Key Safety Invariants
- **Source Isolation**: `irrd.Pool` keys connection buckets by `(addr, canonicalSources)` and never mutates `!s` mid-checkout. A global `MaxTotalConns` cap evicts least-recently-used idle buckets to prevent FD exhaustion.
- **Per-Backend Politeness**: `irrd.QuerierMiddlewarePolite` (100% stdlib) maintains an isolated token bucket, concurrency cap, and 3-state circuit breaker (`Closed` → `Open` → single-probe `HalfOpen`) per logical backend.
- **Zero-Dial Static Prefixes**: Static prefixes and RPSL ranges never dial IRRd unless an AS-SET, ROUTE-SET, or ASN is also present.

---

## 2. Prefix Radix Tree Transformation Pipeline (`radix` & `bgpsieve.Transformer`)

Cached raw expansions store immutable `radix.Tree` instances. Every call to `Transformer.Transform` clones the tree via contiguous slab copy (`Tree.Clone()`) before applying bogon filtering, refinement, exact aggregation, or hyperaggregation so concurrent HTTP requests for different vendors or flags never mutate shared state.

```mermaid
flowchart TD
    IN["Raw IRR Prefixes & RPSL Ranges"] --> PARSE["radix.ParsePrefix / ExpandRange"]
    PARSE --> FILTER{"Matches AF and masklen <= maxlen?"}
    FILTER -->|No| DROP["Discard"]
    FILTER -->|Yes| INSERT["radix.Tree.Insert (Compressed Patricia Trie)"]
    INSERT --> CLONE["Tree.Clone() (Slab Copy)"]
    CLONE --> BOGON{"StripBogons?"}
    BOGON -->|Yes| DO_BOGON["Tree.StripBogons()"]
    BOGON -->|No| REFINE
    DO_BOGON --> REFINE{"-R refine?"}
    REFINE -->|Yes| DO_REFINE["Tree.Refine(R): mark masklen < R as aggregate [len, R], descendants <= R as glue"]
    REFINE -->|No| REFLOW
    DO_REFINE --> REFLOW{"-r refineLow?"}
    REFLOW -->|Yes| DO_REFLOW["Tree.RefineLow(r): raise aggregateLow = r for masklen <= r"]
    REFLOW -->|No| AGG
    DO_REFLOW --> AGG{"-A or -H?"}
    AGG -->|Yes| DO_AGG["Tree.Aggregate(): post-order sibling merge + son range chains"]
    AGG -->|No| HYPER
    DO_AGG --> HYPER{"-H hyperaggregate?"}
    HYPER -->|Yes| DO_HYPER["Tree.HyperAggregate(): pre-order clear isAggregate, mark all descendants as glue"]
    HYPER -->|No| GUARD
    DO_HYPER --> GUARD{"MaxPrefixes > 0 and exceeded?"}
    GUARD -->|Yes| ERR["Return ErrPrefixLimitExceeded (HTTP 422)"]
    GUARD -->|No| EMIT["Tree.Entries() -> format.Interface -> io.Writer"]
```

### Correctness Verification
`FuzzRadixAggregationInvariants` (`radix/fuzz_test.go`) verifies across millions of randomly generated prefix sets that:
1. Exact aggregation (`Aggregate()`) matches every prefix present in the original set and rejects every prefix absent from the original set.
2. Hyperaggregation (`HyperAggregate()`) covers every original prefix with minimal non-overlapping supernets.

---

## 3. Minimal Interface & Type Relationships

Every custom interface in `bgpsieve` has strictly **1 or 2 methods** with `*Func` adapters and composable middleware chains (`*Chain`), while lifecycle teardown (`io.Closer`) remains at process ownership boundaries:

```mermaid
classDiagram
    class Generator {
        <<interface>>
        +Generate(ctx, req, w) (*Result, error)
    }

    class Expander {
        <<interface>>
        +Expand(ctx, req) (*RawResult, error)
    }

    class Transformer {
        <<interface>>
        +Transform(ctx, raw, opts) (*Result, error)
    }

    class Renderer {
        <<interface>>
        +Render(ctx, w, res, vendor, opts) error
    }

    class Querier {
        <<interface>>
        +QueryBatch(ctx, req) ([]Response, error)
    }

    class RawCache {
        <<interface>>
        +Get(ctx, key) (*CachedExpansion, bool)
        +Set(ctx, key, val)
    }

    class CacheInvalidator {
        <<interface>>
        +Invalidate(ctx, filter) int
    }

    class FormatInterface {
        <<interface>>
        +Format(w, res, opts) error
    }

    class VendorSpec {
        +Vendor Vendor
        +SupportedGenerations []Generation
        +DefaultASWidths map
        +SupportsMixedAF bool
        +Formatter format.Interface
    }

    class Result {
        +V4 *radix.Tree
        +V6 *radix.Tree
        +ASNs *asn.Set
        +Stats ExpansionStats
    }

    class Tree {
        -nodes []node
        +Insert(prefix)
        +Lookup(prefix) (Entry, bool)
        +Clone() *Tree
        +StripBogons() int
        +Refine(hi)
        +RefineLow(lo)
        +Aggregate()
        +HyperAggregate()
        +Entries() iter.Seq~Entry~
    }

    class Set {
        -blocks map[uint16]*[1024]uint64
        +Add(asn) bool
        +Delete(asn) bool
        +Contains(asn) bool
        +All() iter.Seq~ASN~
    }

    Generator --> Expander
    Generator --> Transformer
    Generator --> Renderer
    Expander --> Querier
    Expander ..> RawCache : ExpanderMiddlewareCache
    Renderer --> VendorSpec
    VendorSpec --> FormatInterface
    Transformer --> Result
    Result --> Tree
    Result --> Set
```

### Registry work limits

Expansion and covering-record validation share a request budget. Consumers process up to 1,000 commands at a time. The limits are 100,000 commands, 64 mebibytes of data payloads, 1,000,000 tokens, 250,000 tokens per reply and 250,000 input routes including repeated routes and validation records. A token must fit the Go scanner's 64 kibibyte buffer. The default autonomous system limit is 50,000 with at most 16 mebibytes of bitmap pages per set. Breadth-first expansion limits visited sets to 50,000. A limit error aborts the request before cache insertion or configuration output.
