package main

import (
	"io/fs"
	"net/http"
	"path"
	"strings"

	"tunnel-gate/internal/webui"
)

func (s *Server) spaHandler() http.Handler {
	sub, err := webui.Dist()
	if err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			s.handleDiscoveryJSON(w, r)
		})
	}
	fileServer := http.FileServer(http.FS(sub))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/") {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
			return
		}
		// Keep machine-friendly JSON discovery at GET / when callers explicitly ask for JSON.
		if p == "/" && strings.Contains(r.Header.Get("Accept"), "application/json") && !strings.Contains(r.Header.Get("Accept"), "text/html") {
			s.handleDiscoveryJSON(w, r)
			return
		}
		clean := strings.TrimPrefix(path.Clean(p), "/")
		if clean != "" && clean != "." {
			if info, statErr := fs.Stat(sub, clean); statErr == nil && !info.IsDir() {
				if strings.HasPrefix(clean, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				fileServer.ServeHTTP(w, r)
				return
			}
		}
		// If dist/index.html hasn't been built yet, serve JSON discovery cleanly.
		indexBytes, readErr := fs.ReadFile(sub, "index.html")
		if readErr != nil {
			s.handleDiscoveryJSON(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(indexBytes)
	})
}

func (s *Server) handleDiscoveryJSON(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"service":       "tunnel-gate",
		"version":       version,
		"defaultDomain": s.defaultDomain,
		"connect":       "/connect",
		"docs":          "/llms.txt",
		"openapi":       "/openapi.json",
		"health":        "/healthz",
		"auth":          "/api/auth/me",
		"me":            "/api/me",
		"info":          "/api/info",
		"sessions":      "/api/sessions",
		"audit":         "/api/audit",
		"api":           "/api/apps",
	})
}
