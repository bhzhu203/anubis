package lib

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/TecharoHQ/anubis"
	"github.com/TecharoHQ/anubis/lib/geoip/geoiptest"
	"github.com/TecharoHQ/anubis/lib/policy"
)

func TestInvalidChallengeMethod(t *testing.T) {
	if _, err := LoadPoliciesOrDefault(t.Context(), "testdata/invalid-challenge-method.yaml", 4, "info", false); !errors.Is(err, policy.ErrChallengeRuleHasWrongAlgorithm) {
		t.Fatalf("wanted error %v but got %v", policy.ErrChallengeRuleHasWrongAlgorithm, err)
	}
}

func TestBadConfigs(t *testing.T) {
	finfos, err := os.ReadDir("config/testdata/bad")
	if err != nil {
		t.Fatal(err)
	}

	for _, st := range finfos {
		t.Run(st.Name(), func(t *testing.T) {
			if _, err := LoadPoliciesOrDefault(t.Context(), filepath.Join("config", "testdata", "bad", st.Name()), anubis.DefaultDifficulty, "info", false); err == nil {
				t.Fatal(err)
			} else {
				t.Log(err)
			}
		})
	}
}

func TestLoadPoliciesOrDefaultForCheckSkipsStore(t *testing.T) {
	dir := t.TempDir()
	// A directory can never be opened as a bbolt database, so a check that
	// tried to open the configured store would fail here.
	dbPath := filepath.Join(dir, "anubis.bdb")
	if err := os.Mkdir(dbPath, 0o755); err != nil {
		t.Fatal(err)
	}

	fname := filepath.Join(dir, "policy.yaml")
	cfg := "bots:\n" +
		"  - name: test\n" +
		"    action: ALLOW\n" +
		"    expression: \"true\"\n" +
		"store:\n" +
		"  backend: bbolt\n" +
		"  parameters:\n" +
		"    path: " + dbPath + "\n"
	if err := os.WriteFile(fname, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}

	pol, err := LoadPoliciesOrDefaultForCheck(t.Context(), fname, anubis.DefaultDifficulty, "info", false)
	if err != nil {
		t.Fatalf("check mode should not open the configured store: %v", err)
	}
	if pol.Store.IsPersistent() {
		t.Fatal("check mode should use an in-memory store")
	}

	if _, err := LoadPoliciesOrDefault(t.Context(), fname, anubis.DefaultDifficulty, "info", false); err == nil {
		t.Fatal("normal loads should still open the configured store")
	}
}

func TestGoodConfigs(t *testing.T) {
	finfos, err := os.ReadDir("config/testdata/good")
	if err != nil {
		t.Fatal(err)
	}

	for _, st := range finfos {
		t.Run(st.Name(), func(t *testing.T) {
			t.Run("with-geoip", func(t *testing.T) {
				ctx := geoiptest.WithMockGeoIP(t)
				if _, err := LoadPoliciesOrDefault(ctx, filepath.Join("config", "testdata", "good", st.Name()), anubis.DefaultDifficulty, "info", false); err != nil {
					t.Fatal(err)
				}
			})

			t.Run("without-geoip", func(t *testing.T) {
				if _, err := LoadPoliciesOrDefault(t.Context(), filepath.Join("config", "testdata", "good", st.Name()), anubis.DefaultDifficulty, "info", false); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}
