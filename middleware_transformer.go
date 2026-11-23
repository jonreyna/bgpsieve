package bgpsieve

// MiddlewareTransformer decorates a [Transformer] with cross-cutting behavior
// such as policy filtering (for example, RPKI validation) or tracing.
type MiddlewareTransformer func(Transformer) Transformer
