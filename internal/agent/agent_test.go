package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"password=hunter22 failed":                          "password=[REDACTED:secret-assignment] failed",
		"Authorization: Bearer abcdefghijklmnop1234567890": "Authorization: Bearer [REDACTED:bearer]",
		"dial postgres://app:s3cr3t@db:5432/x":             "dial postgres://[REDACTED:url-credentials]@db:5432/x",
		"key AKIAABCDEFGHIJKLMNOP used":                    "key [REDACTED:aws-key] used",
		"mail bob@example.com sent":                        "mail [REDACTED:email] sent",
	}
	for in, want := range cases {
		got, n := Redact(in)
		assert.Equal(t, want, got)
		assert.Positive(t, n, in)
	}
	got, n := Redact("GET /healthz 200 in 3ms")
	assert.Equal(t, "GET /healthz 200 in 3ms", got)
	assert.Zero(t, n)
	got, _ = Redact("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----")
	assert.Equal(t, "[REDACTED:private-key]", got)
}

type fakeCluster struct {
	mu      sync.Mutex
	logs    map[string]string // ns/pod/container -> log text
	asked   []string
	failPod string
}

func (f *fakeCluster) handler(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer kube-token" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/v1/pods" {
		fmt.Fprint(w, `{"items":[
		 {"metadata":{"name":"checkout-1","namespace":"shop"},"spec":{"nodeName":"n1","containers":[{"name":"app"}]}},
		 {"metadata":{"name":"gone","namespace":"shop"},"spec":{"nodeName":"n1","containers":[{"name":"app"}]}},
		 {"metadata":{"name":"sys","namespace":"kube-system"},"spec":{"nodeName":"n1","containers":[{"name":"c"}]}}]}`)
		return
	}
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // api v1 namespaces ns pods pod log
	if len(parts) == 7 && parts[6] == "log" {
		key := parts[3] + "/" + parts[5] + "/" + r.URL.Query().Get("container")
		f.mu.Lock()
		f.asked = append(f.asked, key+"@"+r.URL.Query().Get("sinceTime"))
		text, ok := f.logs[key]
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusBadRequest) // container not started
			return
		}
		fmt.Fprint(w, text)
		return
	}
	w.WriteHeader(http.StatusNotFound)
}

type fakeKS struct {
	mu     sync.Mutex
	docs   []Doc
	beats  []map[string]any
	status int
	auth   []string
}

func (k *fakeKS) handler(w http.ResponseWriter, r *http.Request) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.auth = append(k.auth, r.Header.Get("Authorization"))
	if k.status != 0 {
		w.WriteHeader(k.status)
		return
	}
	b, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/api/k8s-logs/_multi":
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			var d Doc
			if json.Unmarshal([]byte(l), &d) == nil {
				k.docs = append(k.docs, d)
			}
		}
	case "/api/v1/agents/heartbeat":
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		k.beats = append(k.beats, m)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func setup(t *testing.T, cfg Config) (*Agent, *fakeCluster, *fakeKS) {
	fc := &fakeCluster{logs: map[string]string{}}
	ks := &fakeKS{}
	ck := httptest.NewServer(http.HandlerFunc(fc.handler))
	ksrv := httptest.NewServer(http.HandlerFunc(ks.handler))
	t.Cleanup(ck.Close)
	t.Cleanup(ksrv.Close)
	cfg.Server, cfg.Token, cfg.Name, cfg.Cluster = ksrv.URL, "ingest-token", "node-a", "lab"
	cfg.Exclude = append(cfg.Exclude, "kube-system")
	a, err := New(cfg, &KubeAPI{Server: ck.URL, Token: func() (string, error) { return "kube-token", nil }, HTTP: ck.Client()})
	require.NoError(t, err)
	return a, fc, ks
}

func ts(d time.Duration) string { return time.Now().Add(d).UTC().Format(time.RFC3339Nano) }

func TestShipsRedactedLinesOnceAndSkipsBrokenPods(t *testing.T) {
	a, fc, ks := setup(t, Config{Since: time.Hour})
	fc.logs["shop/checkout-1/app"] = ts(-2*time.Minute) + " order 17 failed password=hunter22\n" + ts(-time.Minute) + " retrying\n"
	n, err := a.Once(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 2, n)
	require.Len(t, ks.docs, 2)
	assert.Equal(t, "order 17 failed password=[REDACTED:secret-assignment]", ks.docs[0].Log)
	assert.Equal(t, "shop", ks.docs[0].Kubernetes["namespace_name"])
	assert.Equal(t, "checkout-1", ks.docs[0].Kubernetes["pod_name"])
	assert.Equal(t, "lab", ks.docs[0].Agent["cluster"])
	assert.Equal(t, "Bearer ingest-token", ks.auth[0])
	lines, errs, red, pods := a.Stats()
	assert.EqualValues(t, 2, lines)
	assert.EqualValues(t, 1, errs, "the pod without logs is counted, not fatal")
	assert.EqualValues(t, 1, red)
	assert.EqualValues(t, 2, pods, "kube-system is excluded")

	// Nothing new: nothing is sent again.
	n, err = a.Once(context.Background())
	require.NoError(t, err)
	assert.Zero(t, n)
	assert.Len(t, ks.docs, 2)

	// A new line is shipped alone.
	fc.logs["shop/checkout-1/app"] += ts(time.Second) + " recovered\n"
	n, _ = a.Once(context.Background())
	assert.Equal(t, 1, n)
	assert.Equal(t, "recovered", ks.docs[2].Log)
}

func TestFailedSendIsRetriedWithoutLosingLines(t *testing.T) {
	a, fc, ks := setup(t, Config{Since: time.Hour})
	fc.logs["shop/checkout-1/app"] = ts(-time.Minute) + " one\n"
	ks.status = http.StatusServiceUnavailable
	_, err := a.Once(context.Background())
	assert.ErrorContains(t, err, "HTTP 503")
	ks.mu.Lock()
	ks.status = 0
	ks.mu.Unlock()
	n, err := a.Once(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n, "the line is sent on the next poll")
	assert.Len(t, ks.docs, 1)
}

func TestDryRunSendsNothing(t *testing.T) {
	a, fc, ks := setup(t, Config{Since: time.Hour, DryRun: true})
	fc.logs["shop/checkout-1/app"] = ts(-time.Minute) + " one\n"
	n, err := a.Once(context.Background())
	require.NoError(t, err)
	assert.Equal(t, 1, n)
	assert.Empty(t, ks.docs)
	assert.Empty(t, ks.auth)
}

func TestHeartbeatAndConfigValidation(t *testing.T) {
	a, _, ks := setup(t, Config{})
	require.NoError(t, a.Heartbeat(context.Background()))
	require.Len(t, ks.beats, 1)
	assert.Equal(t, "node-a", ks.beats[0]["name"])
	assert.Equal(t, "kubesearch-agent", ks.beats[0]["kind"])

	_, err := New(Config{Server: "ftp://x", Token: "t"}, nil)
	assert.Error(t, err)
	_, err = New(Config{Server: "http://u:p@x", Token: "t"}, nil)
	assert.ErrorContains(t, err, "credentials")
	_, err = New(Config{Server: "http://x"}, nil)
	assert.ErrorContains(t, err, "token")
}

func TestNamespaceSelection(t *testing.T) {
	a, fc, ks := setup(t, Config{Since: time.Hour, Namespaces: []string{"other"}})
	fc.logs["shop/checkout-1/app"] = ts(-time.Minute) + " one\n"
	n, _ := a.Once(context.Background())
	assert.Zero(t, n)
	assert.Empty(t, ks.docs)
}

func TestKubeconfigToken(t *testing.T) {
	raw := []byte(`current-context: c
contexts: [{name: c, context: {cluster: k, user: u}}]
clusters: [{name: k, cluster: {server: "https://127.0.0.1:16443", insecure-skip-tls-verify: true}}]
users: [{name: u, user: {token: abc}}]`)
	api, err := fromKubeconfig(raw, ".")
	require.NoError(t, err)
	assert.Equal(t, "https://127.0.0.1:16443", api.Server)
	tok, _ := api.Token()
	assert.Equal(t, "abc", tok)

	_, err = fromKubeconfig([]byte(strings.Replace(string(raw), "{token: abc}", "{exec: {command: x}}", 1)), ".")
	assert.ErrorContains(t, err, "exec")
}
