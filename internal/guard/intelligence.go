package guard

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"sync/atomic"
	"time"
)

const incomplete = "osv-evidence-incomplete"
const certificateError = "public-certificate-verification-failed"

type intelligence struct {
	client *http.Client
	calls  atomic.Uint64
}

func newIntelligence() *intelligence {
	client := &http.Client{Transport: http.DefaultTransport.(*http.Transport).Clone(), Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &intelligence{client: client}
}

// 专用 OSV 客户端只请求固定地址，不使用仓库的凭据或证书。网络故障自动重试一次。
func (i *intelligence) call(ctx context.Context, id string, queries []osvQuery) (json.RawMessage, string) {
	method, target := "GET", "vulns/"+id
	var body []byte
	if queries != nil {
		method, target = "POST", "querybatch"
		body, _ = json.Marshal(map[string]any{"queries": queries})
	}
	rule := ""
	for range 2 {
		req, _ := http.NewRequestWithContext(ctx, method, "https://api.osv.dev/v1/"+target, bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		i.calls.Add(1)
		res, err := i.client.Do(req)
		code := 0
		if err == nil {
			code = res.StatusCode
			var data []byte
			data, err = readAtMost(res.Body, 4<<20)
			res.Body.Close()
			if code == 200 && err == nil && validJSON(data) {
				return data, ""
			}
		}
		switch {
		case ctx.Err() != nil:
			return nil, incomplete
		case certificateFailure(err):
			return nil, certificateError
		case os.IsTimeout(err) || code == 408:
			rule = "osv-query-timeout"
		case code == 0 || code == 429 || code >= 500 && code < 600:
			rule = "osv-network-unavailable"
		default:
			return nil, incomplete
		}
	}
	return nil, rule
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version string `json:"version"`
	Page    string `json:"page_token,omitempty"`
}

var advisoryID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// 不接受来自 npm 的任意 URL、请求头和正文，按 OSV 接口重建请求。
func (i *intelligence) respond(w http.ResponseWriter, ctx context.Context, id string, queries []osvQuery) {
	if (queries == nil && !advisoryID.MatchString(id)) || (queries != nil && (id != "" || len(queries) == 0 || len(queries) > 100)) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	doc, rule := i.call(ctx, id, queries)
	json.NewEncoder(w).Encode(map[string]any{"rule": rule, "doc": doc})
}

// 仓库自签证书只用于仓库客户端，不改变 OSV 或子进程的信任链。
func (p *Policy) validRegistryCA(cwd string) bool {
	file := p.RegistryCAFile
	if file == "" {
		return true
	}
	if !OutsideProject(cwd, file) {
		return false
	}
	b, err := limitedRead(file, 4<<20)
	return err == nil && x509.NewCertPool().AppendCertsFromPEM(b)
}

func certificateFailure(err error) bool {
	var cert *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	var invalid x509.CertificateInvalidError
	return errors.As(err, &cert) || errors.As(err, &unknown) || errors.As(err, &host) || errors.As(err, &invalid)
}
