package bgpsieve

// RendererMiddleware decorates a [Renderer] with cross-cutting behavior such as
// distributed tracing or output byte counting.
type RendererMiddleware func(Renderer) Renderer
