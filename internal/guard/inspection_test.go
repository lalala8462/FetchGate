package guard

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"
)

//go:embed testdata/inspection.cjs
var checksJS string

func (p Package) Key() string { return p.Name + "@" + p.Version }

type planNode struct {
	Package
	Parent    int    `json:"parent"`
	Workspace bool   `json:"workspace"`
	Resolved  string `json:"resolved"`
	Integrity string `json:"integrity"`
}

type osvReference struct {
	ID       string    `json:"id"`
	Modified time.Time `json:"modified"`
}

func inspectionDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, npmPlan); err != nil {
		t.Fatal(err)
	}
	return dir
}

// 直接运行随程序嵌入的同一套 JS，HTTP 端使用原任务处理器和可控的 OSV 响应。
func runInspection(t *testing.T, ctx context.Context, g *Gate, mode string, input any) []Finding {
	t.Helper()
	node, cli, err := npmCLI()
	if err != nil {
		t.Skip("npm unavailable")
	}
	g.token = "test"
	srv := httptest.NewServer(http.HandlerFunc(g.handleTask))
	defer srv.Close()
	raw, err := json.Marshal(map[string]any{"policy": g.Policy, "url": srv.URL + "/plan", "input": input, "mode": mode})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, node, "-e", checksJS, cli)
	cmd.Dir = inspectionDir(t)
	cmd.Stdin = bytes.NewReader(raw)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("检查失败 %v %s", err, output)
	}
	if mode == "query" {
		var fs []Finding
		if json.Unmarshal(output, &fs) != nil || len(fs) == 0 {
			t.Fatalf("无查询结果 %s", output)
		}
		return fs
	}
	return g.findings
}

func runQueries(t *testing.T, i *intelligence, packages []Package) []Finding {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return runInspection(t, ctx, &Gate{Policy: publicPolicy(t), intel: i}, "query", packages)
}

func checkPlan(t *testing.T, g *Gate, nodes []planNode) {
	t.Helper()
	runInspection(t, context.Background(), g, "plan", nodes)
}

func checkPackages(t *testing.T, g *Gate, packages []Package) {
	nodes := make([]planNode, len(packages))
	for i, k := range packages {
		nodes[i].Package = k
	}
	checkPlan(t, g, nodes)
}

func TestInspection(t *testing.T) {
	g := NewGate(publicPolicy(t))
	defer g.Close()
	runInspection(t, context.Background(), g, "unit", nil)
}
