// Package agent is the KubeSearch log-shipping agent: it reads pod logs from the Kubernetes API, removes
// secrets on the node and ships the lines to KubeSearch with an ingest-scoped token (it can write logs and
// cannot read anything back).
package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

const (
	maxLineBytes  = 8 << 10
	maxBatchBytes = 4 << 20
	// Version is reported in heartbeats.
	Version = "0.1.0"
)

// Config is everything the agent needs. The ingest token is never a flag: it comes from the environment
// or a file so that it is not visible in the process list.
type Config struct {
	Server        string // KubeSearch base URL
	Token         string
	Index         string
	Name          string // agent name, unique per agent (default: hostname)
	Cluster       string
	Node          string // only pods on this node ("" = all)
	Namespaces    []string
	Exclude       []string
	Since         time.Duration // how far back the first poll reads
	Interval      time.Duration
	MaxPodsPerRun int
	TailLines     int64
	DryRun        bool
	Skip          func(namespace, pod string) bool // optional extra filter
}

// Agent ships logs. Counters are safe to read while it runs.
type Agent struct {
	cfg     Config
	kube    *KubeAPI
	http    *http.Client
	cursors map[string]time.Time
	lines   atomic.Int64
	errs    atomic.Int64
	redacts atomic.Int64
	pods    atomic.Int64
	started time.Time
	Logf    func(format string, args ...any)
}

// New builds an agent. server must be http(s); a token is required unless DryRun.
func New(cfg Config, kube *KubeAPI) (*Agent, error) {
	u, err := url.Parse(cfg.Server)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("--server must be an http(s) URL")
	}
	if u.User != nil {
		return nil, fmt.Errorf("--server must not contain credentials")
	}
	if cfg.Token == "" && !cfg.DryRun {
		return nil, fmt.Errorf("an ingest token is required (KUBESEARCH_INGEST_TOKEN or --token-file)")
	}
	if cfg.Index == "" {
		cfg.Index = "k8s-logs"
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 15 * time.Second
	}
	if cfg.Since <= 0 {
		cfg.Since = 10 * time.Minute
	}
	if cfg.MaxPodsPerRun <= 0 {
		cfg.MaxPodsPerRun = 500
	}
	if cfg.TailLines <= 0 {
		cfg.TailLines = 2000
	}
	if cfg.Name == "" {
		h, _ := os.Hostname()
		cfg.Name = h
	}
	cfg.Server = strings.TrimRight(cfg.Server, "/")
	return &Agent{
		cfg: cfg, kube: kube, cursors: map[string]time.Time{}, started: time.Now(),
		http: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Logf: func(string, ...any) {},
	}, nil
}

type podRef struct {
	ns, name, node string
	containers     []string
}

type podList struct {
	Items []struct {
		Metadata struct {
			Name      string `json:"name"`
			Namespace string `json:"namespace"`
		} `json:"metadata"`
		Spec struct {
			NodeName   string `json:"nodeName"`
			Containers []struct {
				Name string `json:"name"`
			} `json:"containers"`
		} `json:"spec"`
	} `json:"items"`
}

func (a *Agent) get(ctx context.Context, path string, q url.Values) (io.ReadCloser, error) {
	u := a.kube.Server + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if tok, err := a.kube.Token(); err != nil {
		return nil, fmt.Errorf("cannot read the Kubernetes credential")
	} else if tok = strings.TrimSpace(tok); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := a.kube.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("kubernetes API unreachable")
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("kubernetes API answered HTTP %d for %s", resp.StatusCode, path)
	}
	return resp.Body, nil
}

func (a *Agent) listPods(ctx context.Context) ([]podRef, error) {
	q := url.Values{}
	if a.cfg.Node != "" {
		q.Set("fieldSelector", "spec.nodeName="+a.cfg.Node)
	}
	q.Set("limit", "2000")
	body, err := a.get(ctx, "/api/v1/pods", q)
	if err != nil {
		return nil, err
	}
	defer body.Close()
	var pl podList
	if err := json.NewDecoder(io.LimitReader(body, 64<<20)).Decode(&pl); err != nil {
		return nil, fmt.Errorf("unreadable pod list")
	}
	var out []podRef
	for _, it := range pl.Items {
		ns, name := it.Metadata.Namespace, it.Metadata.Name
		if !a.wanted(ns, name) {
			continue
		}
		p := podRef{ns: ns, name: name, node: it.Spec.NodeName}
		for _, c := range it.Spec.Containers {
			p.containers = append(p.containers, c.Name)
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ns+"/"+out[i].name < out[j].ns+"/"+out[j].name })
	if len(out) > a.cfg.MaxPodsPerRun {
		out = out[:a.cfg.MaxPodsPerRun]
	}
	return out, nil
}

func (a *Agent) wanted(ns, pod string) bool {
	for _, x := range a.cfg.Exclude {
		if x == ns {
			return false
		}
	}
	if len(a.cfg.Namespaces) > 0 {
		ok := false
		for _, x := range a.cfg.Namespaces {
			ok = ok || x == ns
		}
		if !ok {
			return false
		}
	}
	return a.cfg.Skip == nil || !a.cfg.Skip(ns, pod)
}

// Doc is one log document, shaped like the Fluent Bit documents so the same searches and the same
// summarizer work on both.
type Doc struct {
	Timestamp  string         `json:"@timestamp"`
	Log        string         `json:"log"`
	Stream     string         `json:"stream,omitempty"`
	Kubernetes map[string]any `json:"kubernetes"`
	Agent      map[string]any `json:"agent"`
}

// readContainer returns the new lines of one container since its cursor.
func (a *Agent) readContainer(ctx context.Context, p podRef, container string) ([]Doc, time.Time, error) {
	key := p.ns + "/" + p.name + "/" + container
	cur, seen := a.cursors[key]
	if !seen {
		cur = time.Now().Add(-a.cfg.Since)
	}
	q := url.Values{"container": {container}, "timestamps": {"true"}, "sinceTime": {cur.UTC().Format(time.RFC3339)}, "limitBytes": {fmt.Sprint(maxBatchBytes)}}
	body, err := a.get(ctx, "/api/v1/namespaces/"+url.PathEscape(p.ns)+"/pods/"+url.PathEscape(p.name)+"/log", q)
	if err != nil {
		return nil, cur, err
	}
	defer body.Close()
	var docs []Doc
	latest := cur
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 0, 64<<10), maxLineBytes*4)
	for sc.Scan() {
		ts, msg, ok := strings.Cut(sc.Text(), " ")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil || !t.After(cur) && seen {
			continue // sinceTime is inclusive and coarse: skip what was already shipped
		}
		if len(msg) > maxLineBytes {
			msg = msg[:maxLineBytes] + "…[truncated]"
		}
		clean, n := Redact(msg)
		a.redacts.Add(int64(n))
		if t.After(latest) {
			latest = t
		}
		docs = append(docs, Doc{
			Timestamp: t.UTC().Format(time.RFC3339Nano), Log: clean, Stream: "stdout",
			Kubernetes: map[string]any{"namespace_name": p.ns, "pod_name": p.name, "container_name": container, "host": p.node},
			Agent:      map[string]any{"name": a.cfg.Name, "version": Version, "cluster": a.cfg.Cluster},
		})
		if int64(len(docs)) >= a.cfg.TailLines {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, cur, fmt.Errorf("unreadable log stream")
	}
	return docs, latest, nil
}

// Once reads every selected pod once and ships what is new. It returns the number of lines shipped.
func (a *Agent) Once(ctx context.Context) (int, error) {
	pods, err := a.listPods(ctx)
	if err != nil {
		a.errs.Add(1)
		return 0, err
	}
	a.pods.Store(int64(len(pods)))
	var all []Doc
	next := map[string]time.Time{} // cursors move only once the lines were shipped, so a failed send is retried
	for _, p := range pods {
		for _, c := range p.containers {
			docs, latest, err := a.readContainer(ctx, p, c)
			if err != nil {
				a.errs.Add(1) // a pod that is starting or gone must not stop the others
				a.Logf("skip %s/%s[%s]: %v", p.ns, p.name, c, err)
				continue
			}
			all = append(all, docs...)
			next[p.ns+"/"+p.name+"/"+c] = latest
		}
	}
	if len(all) > 0 && !a.cfg.DryRun {
		if err := a.ship(ctx, all); err != nil {
			a.errs.Add(1)
			return 0, err
		}
	}
	for k, v := range next {
		a.cursors[k] = v
	}
	if len(all) == 0 {
		return 0, nil
	}
	a.lines.Add(int64(len(all)))
	return len(all), nil
}

func (a *Agent) post(ctx context.Context, path, contentType string, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.cfg.Server+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.cfg.Token)
	req.Header.Set("Content-Type", contentType)
	resp, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("kubesearch unreachable")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("kubesearch answered HTTP %d", resp.StatusCode)
	}
	return nil
}

// ship sends documents as newline-delimited JSON in batches below maxBatchBytes.
func (a *Agent) ship(ctx context.Context, docs []Doc) error {
	var buf bytes.Buffer
	flush := func() error {
		if buf.Len() == 0 {
			return nil
		}
		err := a.post(ctx, "/api/"+url.PathEscape(a.cfg.Index)+"/_multi", "application/x-ndjson", buf.Bytes())
		buf.Reset()
		return err
	}
	for _, d := range docs {
		b, _ := json.Marshal(d)
		if buf.Len()+len(b)+1 > maxBatchBytes {
			if err := flush(); err != nil {
				return err
			}
		}
		buf.Write(b)
		buf.WriteByte('\n')
	}
	return flush()
}

// Heartbeat reports the agent to the registry.
func (a *Agent) Heartbeat(ctx context.Context) error {
	if a.cfg.DryRun {
		return nil
	}
	b, _ := json.Marshal(map[string]any{
		"name": a.cfg.Name, "kind": "kubesearch-agent", "version": Version, "node": a.cfg.Node, "cluster": a.cfg.Cluster,
		"pods": a.pods.Load(), "lines_total": a.lines.Load(), "errors_total": a.errs.Load(),
	})
	return a.post(ctx, "/api/v1/agents/heartbeat", "application/json", b)
}

// Stats are the counters since start.
func (a *Agent) Stats() (lines, errs, redactions, pods int64) {
	return a.lines.Load(), a.errs.Load(), a.redacts.Load(), a.pods.Load()
}

// Run polls until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	t := time.NewTicker(a.cfg.Interval)
	defer t.Stop()
	for {
		n, err := a.Once(ctx)
		if err != nil {
			a.Logf("poll failed: %v", err)
		} else if n > 0 {
			a.Logf("shipped %d lines", n)
		}
		if err := a.Heartbeat(ctx); err != nil {
			a.Logf("heartbeat failed: %v", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
