package docs

import _ "embed"

// OpenAPISpec contains the embedded OpenAPI 3.1 YAML specification for bgpsieved.
//
//go:embed openapi.yaml
var OpenAPISpec []byte
