/* Copyright 2022 Zinc Labs Inc. and Contributors
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
*     http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
 */

package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const goodToken = "ksat_0123456789abcdef.AbCdEfGhIjKlMnOpQrStUvWxYz012345"

type rec struct {
	Method, Path, Auth, XRW string
	Query                   url.Values
	Body                    string
}

type fakeAPI struct {
	srv    *httptest.Server
	seen   []rec
	routes map[string]func(w http.ResponseWriter, r *http.Request, body string)
}

func newAPI(t *testing.T, tls bool) *fakeAPI {
	f := &fakeAPI{routes: map[string]func(http.ResponseWriter, *http.Request, string){}}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		f.seen = append(f.seen, rec{r.Method, r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("X-Requested-With"), r.URL.Query(), string(b)})
		if fn, ok := f.routes[r.Method+" "+r.URL.Path]; ok {
			fn(w, r, string(b))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"no route"}`))
	})
	if tls {
		f.srv = httptest.NewTLSServer(h)
	} else {
		f.srv = httptest.NewServer(h)
	}
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAPI) json(method, path string, status int, body string) {
	f.routes[method+" "+path] = func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

func (f *fakeAPI) last() rec { return f.seen[len(f.seen)-1] }

type harness struct {
	env      Env
	out, err *bytes.Buffer
	kr       *MemoryKeyring
	dir      string
}

func newHarness(t *testing.T, vars map[string]string) *harness {
	h := &harness{out: &bytes.Buffer{}, err: &bytes.Buffer{}, kr: &MemoryKeyring{M: map[string]string{}}, dir: t.TempDir()}
	h.env = Env{
		Stdin: strings.NewReader(""), Stdout: h.out, Stderr: h.err,
		Getenv: func(k string) string { return vars[k] }, ConfigDir: h.dir, Keyring: h.kr,
		ReadPassword: func() (string, error) { return "typed-password", nil },
		Now:          func() time.Time { return time.Now() },
		Sleep:        func(ctx context.Context, d time.Duration) error { return ctx.Err() },
	}
	return h
}

func (h *harness) run(args ...string) int {
	h.out.Reset()
	h.err.Reset()
	return Main(context.Background(), h.env, args)
}

func (h *harness) signIn(t *testing.T, f *fakeAPI) {
	t.Helper()
	cfg := &Config{Current: "t", Contexts: map[string]Context{"t": {Server: f.srv.URL}}}
	require.NoError(t, cfg.Save(h.dir))
	h.kr.M["t"] = goodToken
}

// ---------------------------------------------------------------- sanitizing
func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"plain text":                       "plain text",
		"keep\ttabs\nand newlines":         "keep\ttabs\nand newlines",
		"red \x1b[31mtext\x1b[0m":          "red text",
		"title\x1b]0;owned\x07 set":        "title set",
		"title\x1b]0;owned\x1b\\ set":      "title set",
		"clear\x1b[2J\x1b[H screen":        "clear screen",
		"bell\x07 and nul\x00 and del\x7f": "bell and nul and del",
		"overwrite\rattack":                "overwriteattack",
		"evil\u202etxt.exe":                "eviltxt.exe",
		"zero\u200bwidth\ufeff":            "zerowidth",
		"bad utf8 \xff\xfe here":           "bad utf8  here",
		"c1 control \u009b31m hidden":      "c1 control 31m hidden",
		"two byte esc \x1bc reset":         "two byte esc  reset",
		"dcs \x1bPpayload\x1b\\ done":      "dcs  done",
		"trailing esc \x1b":                "trailing esc ",
		"unicode ok: café, 日本語, 🚀":         "unicode ok: café, 日本語, 🚀",
	}
	for in, want := range cases {
		assert.Equal(t, want, Sanitize(in), "%q", in)
	}
	assert.Equal(t, "ab…", Truncate("abcdef", 3))
	assert.Equal(t, "a b", Truncate("a\nb", 10))
	assert.Equal(t, "x", Truncate("\x1b[31mx", 10))
}

func FuzzSanitize(f *testing.F) {
	for _, s := range []string{"", "plain", "\x1b[31m", "\x1b]0;t\x07", "\u202e", "a\x00b", "\xff", "\x1b", "\x1bP", "\x9b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Sanitize(s)
		for _, r := range out {
			if r == '\t' || r == '\n' {
				continue
			}
			if r < 0x20 || (r >= 0x7f && r <= 0x9f) || r == 0x1b {
				t.Fatalf("control character %U survived in %q (from %q)", r, out, s)
			}
			if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200b || r == 0xfeff {
				t.Fatalf("invisible or bidi character %U survived in %q", r, out)
			}
		}
		if Sanitize(out) != out {
			t.Fatalf("Sanitize is not idempotent for %q", s)
		}
	})
}

// ---------------------------------------------------------------- login and credentials
func TestLoginWithPasswordStoresOnlyAToken(t *testing.T) {
	f := newAPI(t, false)
	f.routes["POST /api/tokens"] = func(w http.ResponseWriter, r *http.Request, body string) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "alice" || p != "typed-password" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"token":"` + goodToken + `","info":{"id":"0123456789abcdef","scope":"read","expires_at":"2026-12-01T00:00:00Z"}}`))
	}
	f.json("GET", "/api/session", 200, `{"validated":true,"user":{"_id":"alice","name":"Alice","role":"admin"},"method":"token","scope":"read"}`)
	h := newHarness(t, nil)
	h.env.StdinTTY = true

	code := h.run("login", "--server", f.srv.URL, "--user", "alice")
	require.Equal(t, ExitOK, code, h.err.String())
	assert.Contains(t, h.out.String(), "Signed in to")
	assert.Contains(t, h.out.String(), "as alice (role admin, token scope read)")
	assert.NotContains(t, h.out.String(), goodToken, "the token is never printed unless asked")

	name := contextName(f.srv.URL)
	assert.Equal(t, goodToken, h.kr.M[name])
	cfg, _ := os.ReadFile(filepath.Join(h.dir, "config.json"))
	assert.NotContains(t, string(cfg), goodToken)
	assert.NotContains(t, string(cfg), "typed-password")
	info, _ := os.Stat(filepath.Join(h.dir, "config.json"))
	assert.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(f.seen[0].Body), &body))
	assert.Equal(t, "read", body["scope"])
	assert.Equal(t, float64(30*24), body["ttl_hours"])
	assert.Equal(t, "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:typed-password")), f.seen[0].Auth)
	assert.Equal(t, "Bearer "+goodToken, f.seen[1].Auth, "the second call proves the token works")
}

func TestLoginRejectsWrongPasswordAndNonTokenCredentials(t *testing.T) {
	f := newAPI(t, false)
	f.json("POST", "/api/tokens", 401, `{"auth":"Invalid credentials"}`)
	h := newHarness(t, nil)
	h.env.StdinTTY = true
	assert.Equal(t, ExitUnauthorized, h.run("login", "--server", f.srv.URL, "--user", "alice"))
	assert.Contains(t, h.err.String(), "wrong user or password")
	assert.Empty(t, h.kr.M)

	f2 := newAPI(t, false)
	f2.json("GET", "/api/session", 200, `{"validated":true,"user":{"_id":"a","role":"admin"},"method":"session"}`)
	h2 := newHarness(t, nil)
	h2.env.Stdin = strings.NewReader("not-a-token\n")
	assert.Equal(t, ExitUnauthorized, h2.run("login", "--server", f2.srv.URL, "--token-stdin"))
	assert.Empty(t, h2.kr.M, "a cookie session is not an API token and is not stored")
}

func TestLoginNeedsATerminalOrAnEnvironmentPassword(t *testing.T) {
	f := newAPI(t, false)
	h := newHarness(t, nil)
	assert.Equal(t, ExitUsage, h.run("login", "--server", f.srv.URL, "--user", "alice"))
	assert.Contains(t, h.err.String(), "KUBESEARCH_PASSWORD")
	assert.Empty(t, f.seen, "nothing is sent before the CLI has a password")
	assert.Equal(t, ExitUsage, h.run("login", "--server", f.srv.URL))
	assert.Equal(t, ExitUsage, h.run("login"))
}

func TestLoginTokenStdinAndKeyringFailure(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/session", 200, `{"validated":true,"user":{"_id":"bob","role":"admin"},"method":"token","scope":"approve"}`)
	h := newHarness(t, nil)
	h.env.Stdin = strings.NewReader(goodToken + "\n")
	require.Equal(t, ExitOK, h.run("login", "--server", f.srv.URL, "--token-stdin", "--name", "lab"), h.err.String())
	assert.Equal(t, goodToken, h.kr.M["lab"])
	assert.Equal(t, "lab", mustConfig(t, h.dir).Current)

	h2 := newHarness(t, nil)
	h2.kr.FailSet = true
	h2.env.Stdin = strings.NewReader(goodToken + "\n")
	assert.Equal(t, ExitError, h2.run("login", "--server", f.srv.URL, "--token-stdin"))
	assert.Contains(t, h2.err.String(), "KUBESEARCH_TOKEN")
	assert.NotContains(t, h2.err.String()+h2.out.String(), goodToken)

	h3 := newHarness(t, nil)
	h3.kr.FailSet = true
	h3.env.Stdin = strings.NewReader(goodToken + "\n")
	require.Equal(t, ExitOK, h3.run("login", "--server", f.srv.URL, "--token-stdin", "--print-token"), h3.err.String())
	assert.Contains(t, h3.out.String(), goodToken, "--print-token is the explicit way to get it out")
}

func mustConfig(t *testing.T, dir string) *Config {
	c, err := LoadConfig(dir)
	require.NoError(t, err)
	return c
}

func TestContextsAndLogout(t *testing.T) {
	f := newAPI(t, false)
	h := newHarness(t, nil)
	cfg := &Config{Current: "a", Contexts: map[string]Context{"a": {Server: f.srv.URL, User: "alice"}, "b": {Server: "https://b.example"}}}
	require.NoError(t, cfg.Save(h.dir))
	h.kr.M["a"], h.kr.M["b"] = "tokA", "tokB"

	h.env.StdoutTTY = true
	require.Equal(t, 0, h.run("context", "ls"))
	assert.Contains(t, h.out.String(), "*  a")
	assert.Equal(t, 0, h.run("context", "use", "b"))
	assert.Equal(t, "b", mustConfig(t, h.dir).Current)
	assert.Equal(t, ExitNotFound, h.run("context", "use", "zzz"))
	assert.Equal(t, 0, h.run("logout"))
	_, ok := h.kr.M["b"]
	assert.False(t, ok)
	assert.Contains(t, h.out.String(), "revoke it under API tokens")
	assert.Equal(t, 0, h.run("context", "rm", "a"))
	assert.NotContains(t, mustConfig(t, h.dir).Contexts, "a")
	_, ok = h.kr.M["a"]
	assert.False(t, ok)
}

func TestTokenPrecedenceAndMissingToken(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/status", 200, `{"status":"ok","reasons":[],"version":"v1","uptime_seconds":5,"indexes":1,"ingest":{"state":"never"},"core":{"state":"not_configured"}}`)
	h := newHarness(t, map[string]string{"KUBESEARCH_TOKEN": "ksat_env.token", "KUBESEARCH_SERVER": f.srv.URL})
	h.kr.M[contextName(f.srv.URL)] = goodToken
	require.Equal(t, 0, h.run("status"))
	assert.Equal(t, "Bearer ksat_env.token", f.seen[0].Auth, "the environment wins over the keyring")

	h2 := newHarness(t, map[string]string{"KUBESEARCH_SERVER": f.srv.URL})
	assert.Equal(t, ExitUnauthorized, h2.run("status"))
	assert.Contains(t, h2.err.String(), "kubesearch login")
	assert.Equal(t, ExitUsage, newHarness(t, nil).run("status"))
}

// ---------------------------------------------------------------- requests, errors and exit codes
func TestRequestsCarryTheTokenAndMarker(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/v1/alerts", 200, `{"total":0,"items":[]}`)
	h := newHarness(t, nil)
	h.signIn(t, f)
	require.Equal(t, 0, h.run("alerts", "ls"))
	r := f.last()
	assert.Equal(t, "Bearer "+goodToken, r.Auth)
	assert.Equal(t, "KubeSearch", r.XRW)
	assert.Equal(t, "open", r.Query.Get("status"))
}

func TestExitCodes(t *testing.T) {
	f := newAPI(t, false)
	h := newHarness(t, nil)
	h.signIn(t, f)
	f.json("GET", "/api/v1/alerts", 401, `{"auth":"Invalid credentials"}`)
	assert.Equal(t, ExitUnauthorized, h.run("alerts", "ls"))
	assert.Contains(t, h.err.String(), "kubesearch login")
	f.json("GET", "/api/v1/findings", 403, `{"error":"No permission:core.Read"}`)
	assert.Equal(t, ExitUnauthorized, h.run("findings", "ls"))
	assert.Contains(t, h.err.String(), "No permission:core.Read")
	f.json("GET", "/api/v1/alerts/7", 404, `{"detail":"alert 7"}`)
	assert.Equal(t, ExitNotFound, h.run("alerts", "show", "7"))
	f.json("GET", "/api/v1/approvals", 502, `{"error":"core service unavailable"}`)
	assert.Equal(t, ExitUnreachable, h.run("approvals", "ls"))
	f.json("GET", "/api/status", 500, `oops`)
	assert.Equal(t, ExitError, h.run("status"))

	assert.Equal(t, ExitUsage, h.run("nonsense"))
	assert.Equal(t, ExitUsage, h.run("alerts", "show", "abc"))
	assert.Equal(t, ExitUsage, h.run("alerts", "ls", "--bogus"))
	assert.Equal(t, ExitUsage, h.run("-o", "xml", "alerts", "ls"))

	dead := newHarness(t, map[string]string{"KUBESEARCH_SERVER": "http://127.0.0.1:1", "KUBESEARCH_TOKEN": "ksat_a.b"})
	assert.Equal(t, ExitUnreachable, dead.run("status"))
	assert.Contains(t, dead.err.String(), "cannot reach 127.0.0.1:1")
}

func TestServerMessagesAreUntrustedText(t *testing.T) {
	f := newAPI(t, false)
	h := newHarness(t, nil)
	h.signIn(t, f)
	evil := "\\u001b[2J\\u001b]0;pwned\\u0007" + strings.Repeat("A", 500)
	f.json("GET", "/api/v1/alerts", 500, `{"error":"`+evil+`"}`)
	h.run("alerts", "ls")
	msg := h.err.String()
	assert.NotContains(t, msg, "\x1b")
	assert.NotContains(t, msg, "pwned")
	assert.LessOrEqual(t, len(msg), 400, "a long server message is cut short")
}

func TestOutputFormatDefaultsAndSanitizing(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/v1/alerts", 200, `{"total":1,"items":[{"id":3,"title":"OOM \u001b[31mkilled\u001b[0m \u202etxt","severity":"high","status":"open","namespace":"shop","source":"k8sgpt","count":4}]}`)
	h := newHarness(t, nil)
	h.signIn(t, f)

	h.env.StdoutTTY = true
	require.Equal(t, 0, h.run("alerts", "ls"))
	assert.Contains(t, h.out.String(), "SEVERITY")
	assert.NotContains(t, h.out.String(), "\x1b")
	assert.Contains(t, h.out.String(), "OOM killed txt")

	h.env.StdoutTTY = false
	require.Equal(t, 0, h.run("alerts", "ls"))
	var line map[string]any
	require.NoError(t, json.Unmarshal(h.out.Bytes(), &line), "piped output is NDJSON by default: %s", h.out.String())
	assert.Equal(t, "high", line["severity"])

	require.Equal(t, 0, h.run("-o", "json", "alerts", "ls"))
	var arr []map[string]any
	require.NoError(t, json.Unmarshal(h.out.Bytes(), &arr))
	assert.Len(t, arr, 1)
}

func TestFilterFlagsBecomeQueryParameters(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/v1/findings", 200, `{"total":0,"items":[]}`)
	f.json("GET", "/api/v1/alerts", 200, `{"total":0,"items":[]}`)
	h := newHarness(t, nil)
	h.signIn(t, f)
	require.Equal(t, 0, h.run("findings", "ls", "--severity", "critical", "--scanner", "trivy", "--target", "img", "--q", "CVE", "--limit", "5", "--status", "resolved"))
	q := f.last().Query
	assert.Equal(t, "critical", q.Get("severity"))
	assert.Equal(t, "trivy", q.Get("scanner"))
	assert.Equal(t, "img", q.Get("target"))
	assert.Equal(t, "CVE", q.Get("q"))
	assert.Equal(t, "5", q.Get("limit"))
	assert.Equal(t, "resolved", q.Get("status"))
	require.Equal(t, 0, h.run("alerts", "ls", "--severity", "high"))
	assert.Equal(t, "high", f.last().Query.Get("severity"))
}

// ---------------------------------------------------------------- logs
func TestLogsSearchBuildsTheQueryAndCleansTheOutput(t *testing.T) {
	f := newAPI(t, false)
	f.routes["POST /es/k8s-logs/_search"] = func(w http.ResponseWriter, r *http.Request, body string) {
		_, _ = w.Write([]byte(`{"hits":{"hits":[{"_id":"d1","_source":{"@timestamp":"2026-10-14T11:00:00Z","level":"error","log":"boom \u001b[2Jwiped","kubernetes":{"namespace_name":"shop","pod_name":"web-1"}}}]}}`))
	}
	h := newHarness(t, nil)
	h.signIn(t, f)
	h.env.StdoutTTY = true
	require.Equal(t, 0, h.run("logs", "search", "error OR OOMKilled", "--since", "2h", "--namespace", "shop", "--limit", "20"), h.err.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(f.last().Body), &body))
	assert.Equal(t, float64(20), body["size"])
	assert.Contains(t, f.last().Body, "error OR OOMKilled")
	assert.Contains(t, f.last().Body, "match_phrase")
	assert.NotContains(t, h.out.String(), "\x1b")
	assert.Contains(t, h.out.String(), "boom wiped")

	assert.Equal(t, ExitUsage, h.run("logs", "search", "--since", "forever"))
	assert.Equal(t, ExitUsage, h.run("logs", "search", "--limit", "0"))
}

func TestLogsTailPrintsEachLineOnceAndStopsOnCancel(t *testing.T) {
	f := newAPI(t, false)
	calls := 0
	f.routes["POST /es/k8s-logs/_search"] = func(w http.ResponseWriter, r *http.Request, _ string) {
		calls++
		_, _ = w.Write([]byte(`{"hits":{"hits":[{"_id":"a","_source":{"@timestamp":"t1","log":"first"}},{"_id":"b","_source":{"@timestamp":"t2","log":"second\u001b[31m"}}]}}`))
	}
	h := newHarness(t, nil)
	h.signIn(t, f)
	ctx, cancel := context.WithCancel(context.Background())
	sleeps := 0
	h.env.Sleep = func(ctx context.Context, d time.Duration) error {
		sleeps++
		if sleeps >= 3 {
			cancel()
		}
		return ctx.Err()
	}
	code := Main(ctx, h.env, []string{"logs", "tail", "--interval", "1s"})
	assert.Equal(t, 0, code)
	assert.GreaterOrEqual(t, calls, 3)
	assert.Equal(t, 1, strings.Count(h.out.String(), "first"), "a line is printed once however often it is returned")
	assert.NotContains(t, h.out.String(), "\x1b")
}

// ---------------------------------------------------------------- approvals
const approvalJSON = `{"id":7,"status":"pending","level":2,"action":{"type":"restart_pod","namespace":"shop","pod":"checkout-1"},"rationale":"crash loop after OOM","diff":"- pod running\n+ pod deleted","blast_radius":"1 pod","created_by":"agent:assistant","expires_at":"2026-10-15T00:00:00Z"}`

func TestApproveShowsTheDiffAndNeedsADeliberateAct(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/v1/approvals/7", 200, approvalJSON)
	f.json("POST", "/api/v1/approvals/7/approve", 200, `{"id":7,"status":"approved"}`)
	h := newHarness(t, nil)
	h.signIn(t, f)

	assert.Equal(t, ExitUsage, h.run("approvals", "approve", "7"), "no reason")
	assert.Contains(t, h.err.String(), "needs a reason")

	assert.Equal(t, ExitUsage, h.run("approvals", "approve", "7", "--reason", "reviewed"), "no terminal and no --confirm")
	assert.Contains(t, h.err.String(), "restart pod shop/checkout-1")
	assert.Contains(t, h.err.String(), "pod deleted", "the diff is shown before anything is decided")
	assert.Contains(t, h.err.String(), "--confirm 7")

	assert.Equal(t, ExitUsage, h.run("approvals", "approve", "7", "--reason", "reviewed", "--confirm", "8"))
	for _, r := range f.seen {
		assert.NotEqual(t, "POST", r.Method, "nothing was posted without confirmation")
	}

	require.Equal(t, 0, h.run("approvals", "approve", "7", "--reason", "reviewed the diff", "--confirm", "7"), h.err.String())
	assert.Contains(t, h.out.String(), "Proposal 7 is now approved")
	var body map[string]string
	require.NoError(t, json.Unmarshal([]byte(f.last().Body), &body))
	assert.Equal(t, "reviewed the diff", body["reason"])
}

func TestApproveOnATerminalMustRetypeTheId(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/v1/approvals/7", 200, approvalJSON)
	f.json("POST", "/api/v1/approvals/7/reject", 200, `{"id":7,"status":"rejected"}`)
	h := newHarness(t, nil)
	h.signIn(t, f)
	h.env.StdinTTY = true

	h.env.Stdin = strings.NewReader("yes\n")
	assert.Equal(t, ExitError, h.run("approvals", "reject", "7"))
	assert.Contains(t, h.err.String(), "nothing was changed")
	h.env.Stdin = strings.NewReader("7\n")
	require.Equal(t, 0, h.run("approvals", "reject", "7"), h.err.String())
	assert.Contains(t, h.out.String(), "now rejected")
}

func TestApproveRefusesAnInsecureConnectionAndDecidedProposals(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/v1/approvals/7", 200, strings.Replace(approvalJSON, `"pending"`, `"approved"`, 1))
	h := newHarness(t, nil)
	h.signIn(t, f)
	assert.Equal(t, ExitUsage, h.run("--insecure", "approvals", "approve", "7", "--reason", "ok", "--confirm", "7"))
	assert.Contains(t, h.err.String(), "refusing to approve")
	assert.Equal(t, ExitError, h.run("approvals", "approve", "7", "--reason", "reviewed", "--confirm", "7"))
	assert.Contains(t, h.err.String(), "already approved")
}

func TestApprovalsListAndShow(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/v1/approvals", 200, "["+approvalJSON+"]")
	f.json("GET", "/api/v1/approvals/7", 200, approvalJSON)
	h := newHarness(t, nil)
	h.signIn(t, f)
	h.env.StdoutTTY = true
	require.Equal(t, 0, h.run("approvals", "ls"))
	assert.Contains(t, h.out.String(), "restart pod shop/checkout-1")
	assert.Equal(t, "pending", f.last().Query.Get("status"))
	require.Equal(t, 0, h.run("approvals", "show", "7"))
	assert.Contains(t, h.out.String(), "blast radius")
}

// ---------------------------------------------------------------- ask and ingest
func TestAskPrintsTheAnswerWithItsEvidenceAndTheAILabel(t *testing.T) {
	f := newAPI(t, false)
	f.json("POST", "/api/v1/ask", 200, `{"answer":{"text":"Checkout was OOMKilled.\u001b[2J","evidence":["k8s-logs/abc"],"runbooks":["oomkilled"]},"model":"m:1","proposals":[9]}`)
	h := newHarness(t, nil)
	h.signIn(t, f)
	h.env.StdoutTTY = true
	require.Equal(t, 0, h.run("ask", "why", "is", "checkout", "down?"), h.err.String())
	assert.Contains(t, f.last().Body, "why is checkout down?")
	out := h.out.String()
	assert.Contains(t, out, "Checkout was OOMKilled.")
	assert.Contains(t, out, "evidence: k8s-logs/abc")
	assert.Contains(t, out, "runbook:  oomkilled")
	assert.Contains(t, out, "kubesearch approvals show 9")
	assert.Contains(t, out, "AI-generated by m:1")
	assert.NotContains(t, out, "\x1b")
}

func TestIngestSendsTheRawReport(t *testing.T) {
	f := newAPI(t, false)
	f.json("POST", "/api/v1/ingest/trivy", 200, `{"target":"img","inserted":3,"updated":1,"resolved":0,"alerts":0}`)
	h := newHarness(t, nil)
	h.signIn(t, f)
	report := `{"ArtifactName":"img","Results":[]}`
	h.env.Stdin = strings.NewReader(report)
	h.env.StdoutTTY = true
	require.Equal(t, 0, h.run("ingest", "trivy", "-", "--target", "img"), h.err.String())
	assert.Equal(t, report, f.last().Body)
	assert.Equal(t, "img", f.last().Query.Get("target"))
	assert.Contains(t, h.out.String(), "new")

	file := filepath.Join(t.TempDir(), "r.json")
	require.NoError(t, os.WriteFile(file, []byte(report), 0o600))
	require.Equal(t, 0, h.run("ingest", "trivy", file))
	assert.Equal(t, ExitUsage, h.run("ingest", "nessus", file))
	assert.Equal(t, ExitUsage, h.run("ingest", "trivy", filepath.Join(t.TempDir(), "missing.json")))
}

// ---------------------------------------------------------------- TLS
func TestTLSIsVerifiedUnlessTheOperatorSaysOtherwise(t *testing.T) {
	f := newAPI(t, true)
	f.json("GET", "/api/status", 200, `{"status":"ok","reasons":[],"version":"v","uptime_seconds":1,"indexes":0,"ingest":{"state":"never"},"core":{"state":"not_configured"}}`)
	h := newHarness(t, map[string]string{"KUBESEARCH_TOKEN": "ksat_a.b"})
	assert.Equal(t, ExitUnreachable, h.run("--server", f.srv.URL, "status"), "a self-signed certificate is refused by default")

	cert := f.srv.Certificate()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0o600))
	assert.Equal(t, 0, h.run("--server", f.srv.URL, "--ca-file", ca, "status"), h.err.String())
	assert.NotContains(t, h.err.String(), "WARNING")

	assert.Equal(t, 0, h.run("--server", f.srv.URL, "--insecure", "status"))
	assert.Contains(t, h.err.String(), "TLS certificate verification is disabled", "insecure mode is loud on every run")

	assert.Equal(t, ExitUsage, h.run("--server", f.srv.URL, "--ca-file", "/no/such/file", "status"))
	assert.Equal(t, ExitUsage, h.run("--server", "ftp://x", "status"))
}

// ---------------------------------------------------------------- banner, version, doctor, status, sbom
func TestBannerOnlyOnAnInteractiveTerminal(t *testing.T) {
	h := newHarness(t, nil)
	h.env.StdoutTTY = true
	h.run("version")
	assert.Contains(t, h.out.String(), "█")
	assert.Contains(t, h.out.String(), "kubesearch dev")

	assert.NotContains(t, func() string { h.run("--no-banner", "version"); return h.out.String() }(), "█")
	h.env.StdoutTTY = false
	h.run("version")
	assert.Equal(t, "kubesearch dev\n", h.out.String(), "piped output is just the version")
	h.env.StdoutTTY = true
	h.env.Getenv = func(k string) string {
		if k == "NO_COLOR" {
			return "1"
		}
		return ""
	}
	h.run("version")
	assert.Equal(t, "kubesearch dev\n", h.out.String())
}

func TestStatusShowsDropoutReasons(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/status", 200, `{"status":"critical","reasons":["no log or scanner data accepted for longer than the stale threshold"],"version":"v1","uptime_seconds":3700,"indexes":2,"ingest":{"state":"stale","age_seconds":1200},"core":{"state":"ok"}}`)
	f.json("GET", "/api/v1/status", 200, `{"autonomy":"L2","l3_execute":false,"alerts":4,"findings":120,"ollama":{"reachable":true}}`)
	h := newHarness(t, nil)
	h.signIn(t, f)
	h.env.StdoutTTY = true
	require.Equal(t, 0, h.run("status"))
	out := h.out.String()
	assert.Contains(t, out, "critical")
	assert.Contains(t, out, "stale (last event 20m0s ago)")
	assert.Contains(t, out, "no log or scanner data accepted")
	assert.Contains(t, out, "L2 (execute: false)")
	assert.Contains(t, out, "1h1m40s")
}

func TestDoctor(t *testing.T) {
	f := newAPI(t, false)
	f.routes["GET /healthz"] = func(w http.ResponseWriter, r *http.Request, _ string) {
		w.Header().Set("Date", time.Now().Add(-10*time.Minute).UTC().Format(http.TimeFormat))
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}
	f.json("GET", "/api/session", 200, `{"validated":true,"user":{"_id":"alice","role":"admin"},"method":"token","scope":"read"}`)
	f.json("GET", "/api/status", 200, `{"status":"degraded"}`)
	h := newHarness(t, nil)
	h.signIn(t, f)
	code := h.run("doctor")
	out := h.out.String()
	assert.Equal(t, 0, code, out)
	assert.Contains(t, out, "PASS  signed in as alice")
	assert.Contains(t, out, "WARN  this machine's clock differs")
	assert.Contains(t, out, "WARN  server status: degraded")

	f.json("GET", "/api/session", 401, `{}`)
	assert.Equal(t, ExitError, h.run("doctor"))
	assert.Contains(t, h.out.String(), "FAIL  sign-in")

	dead := newHarness(t, map[string]string{"KUBESEARCH_SERVER": "http://127.0.0.1:1"})
	assert.Equal(t, ExitUnreachable, dead.run("doctor"))
	assert.Contains(t, dead.out.String(), "FAIL  server not reachable")
}

func TestSBOMSummaryAndSave(t *testing.T) {
	f := newAPI(t, false)
	f.json("GET", "/api/sbom", 200, `{"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"urn:uuid:1","version":7,"metadata":{"timestamp":"2026-10-14T00:00:00Z"},"components":[{},{},{}]}`)
	f.routes["GET /api/sbom/signature"] = func(w http.ResponseWriter, r *http.Request, _ string) { _, _ = w.Write([]byte("sigbytes")) }
	h := newHarness(t, nil)
	h.signIn(t, f)
	h.env.StdoutTTY = true
	out := filepath.Join(t.TempDir(), "bom.json")
	require.Equal(t, 0, h.run("sbom", "--out", out), h.err.String())
	assert.Contains(t, h.out.String(), "CycloneDX 1.7")
	assert.Contains(t, h.out.String(), "components")
	assert.Contains(t, h.out.String(), "cosign verify-blob")
	sig, _ := os.ReadFile(out + ".sig")
	assert.Equal(t, "sigbytes", string(sig))
}

func TestLongRunningCommandsGetALongTimeout(t *testing.T) {
	h := newHarness(t, map[string]string{"KUBESEARCH_SERVER": "http://127.0.0.1:1", "KUBESEARCH_TOKEN": "ksat_a.b"})
	a := &app{env: h.env, o: opts{timeout: 30 * time.Second}}
	cl, err := a.longClient()
	require.NoError(t, err)
	assert.GreaterOrEqual(t, cl.conn.Timeout, 10*time.Minute)
	cl2, _, err := a.client(true)
	require.NoError(t, err)
	assert.Equal(t, 30*time.Second, cl2.conn.Timeout)
}
