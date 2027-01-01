package guard

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os/exec"
	"strings"
	"testing"
)

// 直接调用与 npm 安装相同的归档检查器。JS 异常分为明确拒绝和测试基础设施错误。
func inspectArchive(t *testing.T, data []byte, pkg Package, integrity string, count int, limit int64) (map[string]Package, string) {
	t.Helper()
	node, cli, err := npmCLI()
	if err != nil {
		t.Skip("npm unavailable")
	}
	const program = `
const { createRequire } = require('node:module')
const from = createRequire(process.argv[1])
const tar = createRequire(from.resolve('pacote'))('tar')
const bytes = require('node:fs').readFileSync(0)
const args = JSON.parse(process.argv[2])
require('./archive.cjs')(tar, bytes, ...args)
.then(packages => console.log(JSON.stringify({ packages })))
.catch(err => console.log(JSON.stringify({ rule: err.message })))
`
	args, _ := json.Marshal([]any{pkg, integrity, nil, count, limit})
	cmd := exec.Command(node, "-e", program, cli, string(args))
	cmd.Stdin = bytes.NewReader(data)
	cmd.Dir = inspectionDir(t)
	result, err := cmd.CombinedOutput()
	var out struct {
		Packages map[string]Package
		Rule     string
	}
	if err != nil || json.Unmarshal(result, &out) != nil || out.Rule == "" && out.Packages == nil {
		t.Fatalf("检查器异常 %s %v", result, err)
	}
	return out.Packages, out.Rule
}

const MaxEntries = 20000
const MaxExpanded = 512 << 20

const archiveManifest = `{"name":"fixture","version":"1.0.0"}`

func TestSupportedArchives(t *testing.T) {
	k := Package{"fixture", "1.0.0"}
	for _, tc := range []struct {
		name, root string
		paths      []string
		padding    int
	}{
		{"standard", "package", []string{"index.js"}, 0},
		{"root", "legacy", []string{"index.js"}, 0},
		{"dot", "package", []string{"./src/./index.js", "src/././more.js"}, 0},
		{"bundled", "package", []string{"fixtures/node_modules/a/index.js", "node_modules/b/package.json"}, 0},
		{"padding", "package", []string{"index.js"}, 65537},
		{"combined", "legacy", []string{"./src/./index.js", "node_modules/a/./index.js", "node_modules/a/lib/data"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{tc.root + "/package.json": archiveManifest}
			for _, name := range tc.paths {
				files[tc.root+"/"+name] = "fixture"
			}
			data := append(tarBytes(t, files), make([]byte, tc.padding)...)
			sri := digest(data)
			if _, rule := inspectArchive(t, data, k, sri, MaxEntries, MaxExpanded); rule != "" {
				t.Fatal(rule)
			}
		})
	}
}

func requireArchiveRejected(t *testing.T, data []byte, sri string) {
	t.Helper()
	if _, rule := inspectArchive(t, data, Package{"fixture", "1.0.0"}, sri, MaxEntries, MaxExpanded); rule == "" {
		t.Fatal("异常归档不应交付")
	}
}

func TestArchiveDependencies(t *testing.T) {
	parent := Package{"fixture", "1.0.0"}
	files := map[string]string{
		"package/package.json":                               `{"name":"fixture","version":"1.0.0","dependencies":{"inner":"1.0.0","reused":"^2.0.0"},"bundleDependencies":["inner"]}`,
		"package/node_modules/inner/package.json":            `{"name":"inner","version":"1.0.0"}`,
		"package/fixtures/node_modules/example/package.json": archiveManifest,
	}
	data := tarBytes(t, files)
	details, rule := inspectArchive(t, data, parent, digest(data), MaxEntries, MaxExpanded)
	if rule != "" {
		t.Fatal(rule)
	}
	if len(details) != 1 || details["node_modules/inner"] != (Package{"inner", "1.0.0"}) {
		t.Fatal("随包依赖或待检查的本地依赖错误", details)
	}
	files["package/node_modules/inner/package.json"] = "{}"
	body := tarBytes(t, files)
	requireArchiveRejected(t, body, digest(body))
}

func TestArchiveStillRejects(t *testing.T) {
	body := tarBytes(t, map[string]string{"other/package.json": archiveManifest})
	requireArchiveRejected(t, body, "")
	requireArchiveRejected(t, body, digest([]byte("wrong")))
	for name, files := range map[string]map[string]string{
		"multi-root":      {"a/package.json": archiveManifest, "b/index.js": "x"},
		"root-file":       {"a/package.json": archiveManifest, "a": "x"},
		"missing":         {"legacy/node_modules/a/package.json": archiveManifest},
		"identity":        {"legacy/./package.json": `{"name":"other","version":"1.0.0"}`},
		"wrong-version":   {"legacy/package.json": `{"name":"fixture","version":"2.0.0"}`},
		"manifest-limit":  {"legacy/package.json": strings.Repeat(" ", 1<<20) + archiveManifest},
		"absolute":        {"/legacy/package.json": archiveManifest},
		"drive-letter":    {"C:/legacy/package.json": archiveManifest},
		"backslash":       {"legacy/package.json": archiveManifest, "legacy/node_modules/a\\b": "x"},
		"leading-dot":     {"./legacy/package.json": archiveManifest},
		"empty-component": {"legacy/package.json": archiveManifest, "legacy/.//x": "x"},
		"escape":          {"legacy/package.json": archiveManifest, "legacy/node_modules/./a/../b": "x"},
		"collision":       {"legacy/package.json": archiveManifest, "legacy/./package.json": archiveManifest},
		"case-collision":  {"legacy/package.json": archiveManifest, "legacy/lib/FOO.js": "a", "legacy/./Lib/foo.js": "b"},
	} {
		t.Run(name, func(t *testing.T) {
			data := tarBytes(t, files)
			requireArchiveRejected(t, data, digest(data))
		})
	}
}

func gzipFixture(t *testing.T, raw []byte) []byte {
	t.Helper()
	var data bytes.Buffer
	z := gzip.NewWriter(&data)
	if _, err := z.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestArchiveEntryTypes(t *testing.T) {
	for _, kind := range []byte{tar.TypeSymlink, tar.TypeLink, tar.TypeReg, tar.TypeDir} {
		var raw bytes.Buffer
		w := tar.NewWriter(&raw)
		if err := w.WriteHeader(&tar.Header{Name: "package/package.json", Typeflag: tar.TypeReg, Size: int64(len(archiveManifest))}); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, archiveManifest); err != nil {
			t.Fatal(err)
		}
		h := &tar.Header{Name: "package/node_modules/lib/file", Typeflag: kind}
		if kind == tar.TypeSymlink || kind == tar.TypeLink {
			h.Linkname = "package/package.json"
		} else {
			// 文件与目录都不能重复声明。
			if err := w.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		data := gzipFixture(t, raw.Bytes())
		requireArchiveRejected(t, data, digest(data))
	}
}

func TestArchiveGzipMembers(t *testing.T) {
	k := Package{"fixture", "1.0.0"}
	single := tarBytes(t, map[string]string{"package/package.json": archiveManifest, "package/index.js": "x"})
	z, err := gzip.NewReader(bytes.NewReader(single))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	z.Close()
	first, last := gzipFixture(t, raw[:513]), gzipFixture(t, raw[513:])
	multi := bytes.Join([][]byte{first, gzipFixture(t, nil), last}, nil)
	for _, pad := range []int{0, 32} {
		body := append(bytes.Clone(multi), make([]byte, pad)...)
		sri := digest(body)
		if _, rule := inspectArchive(t, body, k, sri, MaxEntries, MaxExpanded); rule != "" {
			t.Fatal(rule)
		}
	}
	badFirst, badLast := bytes.Clone(multi), bytes.Clone(multi)
	badFirst[len(first)-8] ^= 1
	badLast[len(multi)-8] ^= 1
	for name, data := range map[string][]byte{
		"first-crc": badFirst, "last-crc": append(badLast, 0),
		"truncated":            multi[:len(multi)-2],
		"hidden-after-padding": append(bytes.Clone(multi), 0, 0, 1),
		"nonzero-trailer":      append(bytes.Clone(single), 42),
		"hidden-tar":           gzipFixture(t, append(raw, 1)),
		"second-archive":       append(bytes.Clone(single), single...),
	} {
		t.Run(name, func(t *testing.T) { requireArchiveRejected(t, data, digest(data)) })
	}
	for _, limit := range []struct {
		count int
		size  int64
	}{{1, MaxExpanded}, {MaxEntries, int64(len(raw) - 1)}} {
		if _, rule := inspectArchive(t, multi, k, digest(multi), limit.count, limit.size); rule == "" {
			t.Fatal("多段 gzip 绕过资源上限", limit)
		}
	}
}
