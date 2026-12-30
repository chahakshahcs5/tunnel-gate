package main

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInstallScriptsUsePanelHostAndRepo(t *testing.T) {
	s := newServer("127.0.0.1:7501", "127.0.0.1:18080", "", "adm", "gw.example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	h := s.controlRoutes()

	for _, tc := range []struct {
		path string
		want []string
	}{
		{"/install.sh", []string{`SERVER_URL="https://gw.example.com"`, `REPO="chahakshahcs5/tunnel-gate"`, "tunnel-client --3000"}},
		{"/install.ps1", []string{`$ServerUrl = 'https://gw.example.com'`, `$Repo = 'chahakshahcs5/tunnel-gate'`, "tunnel-client-windows-amd64.exe"}},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, tc.path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", tc.path, rec.Code)
		}
		body := rec.Body.String()
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Fatalf("%s missing %q in:\n%s", tc.path, w, body)
			}
		}
	}
}
