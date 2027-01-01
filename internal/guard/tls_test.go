package guard

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// 主仓与作用域仓库使用不同协议。只允许后者拿到它自己的凭据。
func TestMixedRegistryProtocol(t *testing.T) {
	isolatedNpmEnv(t)
	const name = "@team/pkg"
	const version = "1.0.0"
	body := tarBytes(t, map[string]string{"package/package.json": `{"name":"@team/pkg","version":"1.0.0"}`})
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("主仓不应收到作用域请求")
		w.WriteHeader(404)
	}))
	defer primary.Close()
	team := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic" || r.Header.Get("X-FetchGate") != "" || r.Header.Get("Proxy-Authorization") != "" {
			t.Error("认证信息传递不正确")
		}
		if r.URL.Path == "/team/"+name {
			dist := map[string]string{"tarball": "https://" + r.Host + "/team/" + name + "/-/pkg-1.0.0.tgz", "integrity": digest(body)}
			json.NewEncoder(w).Encode(map[string]any{"name": name, "dist-tags": map[string]string{"latest": version},
				"versions": map[string]any{version: map[string]any{"name": name, "version": version, "dist": dist}}})
		} else {
			w.Write(body)
		}
	}))
	defer team.Close()
	t.Setenv("npm_config_registry", primary.URL+"/repo/")
	t.Setenv("NO_PROXY", "*")
	for _, trust := range []bool{false, true} {
		cwd := isolatedNpmProject(t)
		cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: team.Certificate().Raw})
		writeWorkspaceFixture(t, filepath.Dir(cwd), "registry.pem", string(cert))
		writeWorkspaceFixture(t, filepath.Dir(cwd), "userconfig.npmrc", strings.TrimPrefix(team.URL, "https:")+"/team/:_authToken=synthetic\n")
		writeWorkspaceFixture(t, cwd, "package.json", `{"name":"app","version":"1.0.0"}`)
		// npm 直接验证 HTTPS 的 IP 证书，安装器和运行时使用相同的仓库校验。
		selection := registrySelection{primary.URL + "/repo/", map[string]string{"@team": team.URL + "/team/"}}
		cfg := selection.policy()
		if !cfg.validRegistries() {
			t.Fatal("安装器无法生成本地 HTTPS 仓库策略")
		}
		cfg.SkipPackages = []string{"@team/*"}
		if trust {
			cfg.RegistryCAFile = filepath.Join(filepath.Dir(cwd), "registry.pem")
		}
		raw, _ := json.Marshal(cfg)
		p, err := ParsePolicy(raw)
		if err != nil {
			t.Fatal(err)
		}
		r := Run(context.Background(), p, cwd, []string{"add", name, "--ignore-scripts"}, io.Discard, io.Discard)
		if trust && (r.ExitCode != Allow || r.Metrics.VerifiedDeliveries != 1) || !trust && r.ExitCode != Deny || r.Metrics.PublicEvidenceRequests != 0 {
			t.Fatal(trust, r)
		}
	}
}

func TestTaskAuthentication(t *testing.T) {
	g := NewGate(fixturePolicy(t, "https://example.invalid/"))
	defer g.Close()
	g.token = "test"
	for _, route := range []string{"/plan", "/registry"} {
		r := httptest.NewRequest("POST", route, nil)
		w := httptest.NewRecorder()
		g.handleTask(w, r)
		if w.Code != 403 || len(g.findings) != 0 || g.metrics.RegistryRequests != 0 {
			t.Fatal("其他进程不应干扰任务")
		}
	}
}
