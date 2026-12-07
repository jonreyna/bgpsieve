package webui

import (
	"embed"
	"fmt"
	"io/fs"
	"net/http"
)

const (
	uiContentSecurityPolicy = "default-src 'self'; script-src 'self'; style-src 'self'; " +
		"img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
)

// htmlCacheControl revalidates the pages on every load and tells proxies not
// to rewrite them. Proxies that inject scripts, such as Cloudflare's bot
// detection and email obfuscation, add inline code the strict CSP blocks, so
// the injection only leaves an error in the browser console.
const htmlCacheControl = "no-cache, no-transform"

//go:embed assets/*
var embeddedAssets embed.FS

// NewHandler returns an [http.Handler] serving the embedded filter playground
// (GET /), interactive API documentation (GET /docs), OpenAPI YAML specification
// (GET /openapi.yaml), and static assets (GET /static/*) with strict security
// headers and zero third-party dependencies.
func NewHandler(openAPISpec []byte) (http.Handler, error) {

	staticFS, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		return nil, fmt.Errorf("load embedded webui assets: %w", err)
	}

	indexHTML, err := fs.ReadFile(staticFS, "index.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded index.html: %w", err)
	}

	docsHTML, err := fs.ReadFile(staticFS, "docs.html")
	if err != nil {
		return nil, fmt.Errorf("read embedded docs.html: %w", err)
	}

	fileServer := http.StripPrefix("/static/", http.FileServer(http.FS(staticFS)))

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		writeAsset(w, "text/html; charset=utf-8", htmlCacheControl, indexHTML)
	})

	mux.HandleFunc("GET /docs", func(w http.ResponseWriter, _ *http.Request) {
		writeAsset(w, "text/html; charset=utf-8", htmlCacheControl, docsHTML)
	})

	mux.HandleFunc("GET /openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		writeAsset(w, "application/yaml; charset=utf-8", "public, max-age=3600", openAPISpec)
	})

	mux.HandleFunc("GET /static/", func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		w.Header().Set("Cache-Control", "public, max-age=3600")
		fileServer.ServeHTTP(w, r)
	})

	return mux, nil
}

func writeAsset(writer http.ResponseWriter, contentType, cacheControl string, body []byte) {

	setSecurityHeaders(writer)
	writer.Header().Set("Content-Type", contentType)
	writer.Header().Set("Cache-Control", cacheControl)
	writer.WriteHeader(http.StatusOK)
	if _, err := writer.Write(body); err != nil {
		return
	}
}

func setSecurityHeaders(w http.ResponseWriter) {

	w.Header().Set("Content-Security-Policy", uiContentSecurityPolicy)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}
