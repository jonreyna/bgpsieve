package bgpsieve

// MiddlewareRenderer decorates a [Renderer] with cross-cutting behavior such as
// distributed tracing or output byte counting.
type MiddlewareRenderer func(Renderer) Renderer
