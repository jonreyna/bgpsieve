package bgpsieve

// TransformerMiddleware decorates a [Transformer] with cross-cutting behavior
// such as policy filtering (for example, RPKI validation) or tracing.
type TransformerMiddleware func(Transformer) Transformer
