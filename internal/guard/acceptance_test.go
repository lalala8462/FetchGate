package guard

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestBatchPaginationAndSeverity(t *testing.T) {
	timeText := time.Now().UTC().Format(time.RFC3339)
	calls := 0
	details := 0
	intel := newIntelligence()
	intel.client.Transport = responseFunc(func(r *http.Request) (int, string) {
		if r.Method == "POST" {
			calls++
			var q struct{ Queries []osvQuery }
			json.NewDecoder(r.Body).Decode(&q)
			if calls == 1 {
				if len(q.Queries) != 2 {
					t.Fatal("not batched")
				}
				return 200, "{\"results\":[{\"next_page_token\":\"next\"},{\"vulns\":[{\"id\":\"GHSA-fixture\",\"modified\":\"" + timeText + "\"}]}]}"
			}
			if len(q.Queries) != 1 || q.Queries[0].Page != "next" {
				t.Fatal("wrong pagination subset")
			}
			return 200, "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-fixture\",\"modified\":\"" + timeText + "\"}]}]}"
		}
		details++
		return 200, "{\"id\":\"GHSA-fixture\",\"modified\":\"" + timeText + "\",\"database_specific\":{\"severity\":\"LOW\"},\"affected\":[{\"package\":{\"ecosystem\":\"npm\",\"name\":\"one\"},\"versions\":[\"1.0.0\"]},{\"package\":{\"ecosystem\":\"npm\",\"name\":\"two\"},\"versions\":[\"1.0.0\"]}]}"
	})
	r := runQueries(t, intel, []Package{{"one", "1.0.0"}, {"two", "1.0.0"}})
	if calls != 2 || details != 1 || len(r) != 2 || r[0].Failed() || r[1].Failed() || len(r[0].Evidence) != 1 {
		t.Fatal(calls, details, r)
	}

}

func TestManagedChildCleanup(t *testing.T) {
	node, e := exec.LookPath("node")
	if e != nil {
		t.Skip("Node absent")
	}
	dir := t.TempDir()
	js := "const c=require('node:child_process').spawn(process.execPath,['-e',\"setTimeout(()=>require('node:fs').writeFileSync('escaped-marker','synthetic'),700)\"],{stdio:'ignore'}); c.unref();"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, node, "-e", js)
	c.Dir = dir
	if e = runManaged(c); e != nil {
		t.Fatal(e)
	}
	time.Sleep(1200 * time.Millisecond)
	if _, e = os.Stat(filepath.Join(dir, "escaped-marker")); !os.IsNotExist(e) {
		t.Fatal("background task survived managed launcher")
	}
}

func TestPolicyJSONAndGraph(t *testing.T) {
	if _, e := ParsePolicy([]byte("{\"version\":\"a\",\"version\":\"b\",\"registry\":\"http://repo.example.invalid/repo/\"}")); e == nil {
		t.Fatal("duplicate key accepted")
	}

}

func TestArchiveTrailingContent(t *testing.T) {
	k := Package{"fixture", "1.0.0"}
	clean := tarBytes(t, map[string]string{"package/package.json": "{\"name\":\"fixture\",\"version\":\"1.0.0\"}"})
	r, e := gzip.NewReader(bytes.NewReader(clean))
	if e != nil {
		t.Fatal(e)
	}
	raw, e := io.ReadAll(r)
	r.Close()
	if e != nil {
		t.Fatal(e)
	}
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(append(raw, []byte("hidden extra archive")...))
	w.Close()
	if _, rule := inspectArchive(t, b.Bytes(), k, digest(b.Bytes()), MaxEntries, MaxExpanded); rule == "" {
		t.Fatal("trailing content accepted")
	}
}
func TestExplicitNetworkConfigConflict(t *testing.T) {
	isolatedNpmEnv(t)
	for _, tc := range []struct {
		setting, env string
		want         int
	}{
		{"audit=true", "", Review},
		{"https-proxy=http://proxy.example.invalid:1234", "", Review},
		{"https-proxy=http://proxy.example.invalid:1234", "http://proxy.example.invalid:1234", Allow},
		{"noproxy=*", "", Allow},
	} {
		t.Run(tc.setting, func(t *testing.T) {
			dir := isolatedNpmProject(t)
			p := fixturePolicy(t, "https://repo.example.invalid/npm/")
			t.Setenv("npm_config_registry", p.Registry)
			t.Setenv("HTTPS_PROXY", tc.env)
			writeWorkspaceFixture(t, dir, "package.json", `{"name":"fixture","version":"1.0.0"}`)
			writeWorkspaceFixture(t, dir, ".npmrc", tc.setting+"\n")
			r := Run(context.Background(), p, dir, []string{"install", "--ignore-scripts"}, io.Discard, io.Discard)
			if r.ExitCode != tc.want || r.Metrics.RegistryRequests != 0 {
				t.Fatalf("配置处理错误 %+v", r)
			}
		})
	}
}
