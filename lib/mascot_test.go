package lib

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/lib/policy"
	"github.com/TecharoHQ/anubis/web"
)

func readEmbedded(t *testing.T, name string) []byte {
	t.Helper()
	b, err := fs.ReadFile(web.Static, name)
	if err != nil {
		t.Fatalf("can't read embedded %s: %v", name, err)
	}
	return b
}

func TestMascotHostRouting(t *testing.T) {
	pol, err := policy.ParseConfig(t.Context(), strings.NewReader(`bots:
- name: allow
  action: ALLOW
  path_regex: .*
mascot:
  hosts:
    "yfn-us.example.com": ring
    "*.alt.example": ring
`), "test.yaml", 4, "info", false)
	if err != nil {
		t.Fatal(err)
	}

	srv := spawnAnubis(t, Options{Policy: pol})

	for _, mood := range mascotMoods {
		t.Run(mood, func(t *testing.T) {
			variant := readEmbedded(t, "static/img/variants/ring/"+mood+".webp")
			def := readEmbedded(t, "static/img/"+mood+".webp")

			tests := []struct {
				name string
				host string
				want []byte
			}{
				{name: "exact host uses variant", host: "yfn-us.example.com", want: variant},
				{name: "glob host uses variant", host: "www.alt.example", want: variant},
				{name: "other host uses default", host: "example.net", want: def},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					req := httptest.NewRequest(http.MethodGet,
						"http://"+tt.host+anubis.StaticPath+"static/img/"+mood+".webp", nil)
					w := httptest.NewRecorder()
					srv.ServeHTTP(w, req)

					if w.Code != http.StatusOK {
						t.Fatalf("status = %d, want %d", w.Code, http.StatusOK)
					}
					if !bytes.Equal(w.Body.Bytes(), tt.want) {
						t.Fatalf("host %q got %d bytes, want %d bytes", tt.host, w.Body.Len(), len(tt.want))
					}
				})
			}
		})
	}
}

func TestLoadMascotFilesMissingVariant(t *testing.T) {
	_, err := loadMascotFiles(&config.Mascot{Hosts: map[string]string{"example.com": "missing"}})
	if err == nil {
		t.Fatal("wanted error for missing mascot variant")
	}
}
