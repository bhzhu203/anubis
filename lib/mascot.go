package lib

import (
	"fmt"
	"io/fs"
	"net/http"
	"path"

	"github.com/TecharoHQ/anubis/internal"
	"github.com/TecharoHQ/anubis/lib/config"
	"github.com/TecharoHQ/anubis/web"
)

// mascotMoods are the sprite names the challenge page swaps between.
var mascotMoods = []string{"pensive", "happy", "reject"}

const mascotVariantDir = "static/img/variants/"

// mascotFiles maps a variant name to the embedded sprite paths for each mood.
type mascotFiles map[string]map[string]string

// loadMascotFiles resolves and checks every configured variant at startup so a
// missing sprite surfaces in the config instead of as a 404 on the challenge
// page.
func loadMascotFiles(m *config.Mascot) (mascotFiles, error) {
	out := mascotFiles{}
	for host, variant := range m.Hosts {
		if _, ok := out[variant]; ok {
			continue
		}
		files := map[string]string{}
		for _, mood := range mascotMoods {
			fname := path.Join(mascotVariantDir, variant, mood+".webp")
			if !fs.ValidPath(fname) {
				return nil, fmt.Errorf("lib: mascot variant %q (host %q) resolves to invalid path %q", variant, host, fname)
			}
			if _, err := fs.Stat(web.Static, fname); err != nil {
				return nil, fmt.Errorf("lib: mascot variant %q (host %q) is missing %s: %w", variant, host, fname, err)
			}
			files[mood] = fname
		}
		out[variant] = files
	}
	return out, nil
}

// mascotHandler answers the static/img/<mood>.webp URL the templates and
// main.mjs already use, serving the sprite for the request host when one is
// configured and falling back to the default sprite otherwise.
func mascotHandler(m *config.Mascot, variants mascotFiles, mood string, fallback http.Handler) http.Handler {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if files, ok := variants[m.VariantFor(r.Host)]; ok {
			http.ServeFileFS(w, r, web.Static, files[mood])
			return
		}
		fallback.ServeHTTP(w, r)
	})
	return internal.UnchangingCache(internal.NoBrowsing(h))
}
