package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestHistoricalMetadataSelection(t *testing.T) {
	k := Package{"fixture", "2.0.0"}
	good := tarBytes(t, map[string]string{"package/package.json": "{\"name\":\"fixture\",\"version\":\"2.0.0\"}"})
	var oldHits atomic.Int32
	var registry string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repo/fixture":
			m := map[string]any{"name": "fixture", "dist-tags": map[string]string{"latest": "2.0.0"}, "versions": map[string]any{
				"1.0.0": map[string]any{"name": "fixture", "version": "1.0.0", "dist": map[string]string{"tarball": registry + "fixture/-/fixture-1.0.0.tgz"}},
				"2.0.0": map[string]any{"name": "fixture", "version": "2.0.0", "dist": map[string]string{"tarball": registry + "fixture/-/fixture-2.0.0.tgz", "integrity": digest(good)}},
			}}
			json.NewEncoder(w).Encode(m)
		case "/repo/fixture/-/fixture-2.0.0.tgz":
			w.Write(good)
		default:
			oldHits.Add(1)
			w.WriteHeader(404)
		}
	}))
	defer up.Close()
	registry = up.URL + "/repo/"
	p := fixturePolicy(t, registry, k.Name)
	isolatedNpmEnv(t)
	t.Setenv("npm_config_registry", registry)
	for _, version := range []string{"1.0.0", "2.0.0"} {
		dir := isolatedNpmProject(t)
		writeWorkspaceFixture(t, dir, "package.json", `{"name":"project","version":"1.0.0"}`)
		r := Run(context.Background(), p, dir, []string{"add", "fixture@" + version, "--ignore-scripts"}, io.Discard, io.Discard)
		if version == "1.0.0" {
			if r.ExitCode != Review || oldHits.Load() != 0 {
				t.Fatal("不应下载旧版本或静默改选", r)
			}
		} else if _, err := os.Stat(filepath.Join(dir, "node_modules", "fixture", "package.json")); err != nil || r.ExitCode != Allow {
			t.Fatal("无关历史版本影响正常安装", r, err)
		}
	}
}
