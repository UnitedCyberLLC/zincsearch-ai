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
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// parseSince accepts Go durations plus a d suffix for days (7d).
func parseSince(s string) (time.Duration, error) {
	if strings.HasSuffix(s, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(s, "d"))
		if err != nil || n <= 0 {
			return 0, fail(ExitUsage, "bad --since %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fail(ExitUsage, "bad --since %q (examples: 15m, 2h, 7d)", s)
	}
	return d, nil
}

type logLine struct {
	ID, TS, NS, Pod, Level, Msg string
}

func (a *app) searchLogs(ctx context.Context, cl *Client, index, query, namespace string, from time.Time, limit int) ([]logLine, error) {
	must := []any{map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": from.UTC().Format(time.RFC3339Nano)}}}}
	if query != "" {
		must = append(must, map[string]any{"query_string": map[string]any{"query": query}})
	}
	if namespace != "" {
		must = append(must, map[string]any{"match_phrase": map[string]any{"kubernetes.namespace_name": namespace}})
	}
	body := map[string]any{"query": map[string]any{"bool": map[string]any{"must": must}}, "size": limit, "sort": []string{"-@timestamp"}}
	var res struct {
		Hits struct {
			Hits []struct {
				ID     string         `json:"_id"`
				Source map[string]any `json:"_source"`
			} `json:"hits"`
		} `json:"hits"`
	}
	if err := cl.JSON(ctx, http.MethodPost, "/es/"+url.PathEscape(index)+"/_search", nil, body, &res); err != nil {
		return nil, err
	}
	var out []logLine
	for _, h := range res.Hits.Hits {
		s := h.Source
		k8s, _ := s["kubernetes"].(map[string]any)
		out = append(out, logLine{ID: h.ID, TS: get(s, "@timestamp"), NS: get(k8s, "namespace_name"), Pod: get(k8s, "pod_name"),
			Level: get(s, "level"), Msg: get(s, "log", "message", "msg")})
	}
	return out, nil
}

func (a *app) logsCmd() *cobra.Command {
	var since, ns, index string
	var limit int
	var interval time.Duration
	c := &cobra.Command{Use: "logs", Short: "Search and follow logs"}
	search := &cobra.Command{
		Use: "search [QUERY]", Short: "Search logs (Lucene syntax, e.g. 'error OR OOMKilled')", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			d, err := parseSince(since)
			if err != nil {
				return err
			}
			if limit < 1 || limit > 1000 {
				return fail(ExitUsage, "--limit must be 1 to 1000")
			}
			cl, _, err := a.client(true)
			if err != nil {
				return err
			}
			q := ""
			if len(args) == 1 {
				q = args[0]
			}
			lines, err := a.searchLogs(cmd.Context(), cl, index, q, ns, a.env.Now().Add(-d), limit)
			if err != nil {
				return err
			}
			p, err := a.env.printer(a.o.output)
			if err != nil {
				return err
			}
			var rows [][]string
			var items []any
			for _, l := range lines {
				rows = append(rows, []string{l.TS, l.NS, l.Pod, l.Level, l.Msg})
				items = append(items, map[string]any{"id": l.ID, "@timestamp": Sanitize(l.TS), "namespace": Sanitize(l.NS), "pod": Sanitize(l.Pod), "level": Sanitize(l.Level), "message": Sanitize(l.Msg)})
			}
			return p.Rows([]string{"TIME", "NAMESPACE", "POD", "LEVEL", "MESSAGE"}, rows, items)
		},
	}
	tail := &cobra.Command{
		Use: "tail [QUERY]", Short: "Follow new log lines (polls the search API)", Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, _, err := a.client(true)
			if err != nil {
				return err
			}
			q := ""
			if len(args) == 1 {
				q = args[0]
			}
			if interval < time.Second {
				interval = time.Second
			}
			ctx := cmd.Context()
			seen := map[string]struct{}{}
			from := a.env.Now().Add(-time.Minute)
			for {
				lines, err := a.searchLogs(ctx, cl, index, q, ns, from, 200)
				if err != nil {
					if ctx.Err() != nil {
						return nil
					}
					return err
				}
				sort.Slice(lines, func(i, j int) bool { return lines[i].TS < lines[j].TS })
				for _, l := range lines {
					if _, dup := seen[l.ID]; dup {
						continue
					}
					seen[l.ID] = struct{}{}
					fmt.Fprintf(a.env.Stdout, "%s %s/%s %s %s\n", Sanitize(l.TS), Sanitize(l.NS), Sanitize(l.Pod), Sanitize(l.Level), strings.ReplaceAll(Sanitize(l.Msg), "\n", " "))
				}
				if len(seen) > 5000 { // bounded memory
					seen = map[string]struct{}{}
				}
				if err := a.env.Sleep(ctx, interval); err != nil {
					return nil
				}
				from = a.env.Now().Add(-2 * interval)
			}
		},
	}
	for _, sc := range []*cobra.Command{search, tail} {
		sc.Flags().StringVar(&ns, "namespace", "", "only this namespace")
		sc.Flags().StringVar(&index, "index", "k8s-logs", "log index")
	}
	search.Flags().StringVar(&since, "since", "1h", "how far back (15m, 2h, 7d)")
	search.Flags().IntVar(&limit, "limit", 50, "most lines to return")
	tail.Flags().DurationVar(&interval, "interval", 3*time.Second, "polling interval")
	c.AddCommand(search, tail)
	return c
}

func (a *app) listCmd(use, short, path string, flags func(*cobra.Command, url.Values), headers []string, cols func(map[string]any) []string) *cobra.Command {
	q := url.Values{}
	cmd := &cobra.Command{
		Use: use, Short: short, Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cl, _, err := a.client(true)
			if err != nil {
				return err
			}
			var raw any
			if err := cl.JSON(cmd.Context(), http.MethodGet, path, q, nil, &raw); err != nil {
				return err
			}
			var list []any
			switch v := raw.(type) {
			case map[string]any:
				list, _ = v["items"].([]any)
			case []any:
				list = v
			}
			p, err := a.env.printer(a.o.output)
			if err != nil {
				return err
			}
			var rows [][]string
			var items []any
			for _, it := range list {
				m, _ := it.(map[string]any)
				rows = append(rows, cols(m))
				items = append(items, it)
			}
			return p.Rows(headers, rows, items)
		},
	}
	flags(cmd, q)
	return cmd
}

func strFlag(cmd *cobra.Command, q url.Values, name, key, def, usage string) {
	v := new(string)
	cmd.Flags().StringVar(v, name, def, usage)
	prev := cmd.PreRun
	cmd.PreRun = func(c *cobra.Command, args []string) {
		if prev != nil {
			prev(c, args)
		}
		if *v != "" {
			q.Set(key, *v)
		}
	}
}

func intFlag(cmd *cobra.Command, q url.Values, name, key string, def int, usage string) {
	v := new(int)
	cmd.Flags().IntVar(v, name, def, usage)
	prev := cmd.PreRun
	cmd.PreRun = func(c *cobra.Command, args []string) {
		if prev != nil {
			prev(c, args)
		}
		q.Set(key, strconv.Itoa(*v))
	}
}

func (a *app) alertsCmd() *cobra.Command {
	c := &cobra.Command{Use: "alerts", Short: "List and inspect alerts"}
	ls := a.listCmd("ls", "List alerts, most severe first", "/api/v1/alerts", func(cmd *cobra.Command, q url.Values) {
		strFlag(cmd, q, "status", "status", "open", "open, acknowledged, resolved or suppressed")
		strFlag(cmd, q, "severity", "severity", "", "critical, high, medium, low or info")
		strFlag(cmd, q, "q", "q", "", "search text")
		intFlag(cmd, q, "limit", "limit", 50, "most alerts to return")
	}, []string{"ID", "SEVERITY", "STATUS", "NAMESPACE", "SOURCE", "COUNT", "TITLE"}, func(m map[string]any) []string {
		return []string{get(m, "id"), get(m, "severity"), get(m, "status"), get(m, "namespace"), get(m, "source"), get(m, "count"), get(m, "title")}
	})
	show := &cobra.Command{Use: "show ID", Short: "Show one alert with its evidence", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		id, err := numericID(args[0])
		if err != nil {
			return err
		}
		cl, _, err := a.client(true)
		if err != nil {
			return err
		}
		var m map[string]any
		if err := cl.JSON(cmd.Context(), http.MethodGet, "/api/v1/alerts/"+id, nil, nil, &m); err != nil {
			return err
		}
		p, err := a.env.printer(a.o.output)
		if err != nil {
			return err
		}
		pairs := [][2]string{{"id", get(m, "id")}, {"title", get(m, "title")}, {"severity", get(m, "severity")}, {"status", get(m, "status")},
			{"source", get(m, "source")}, {"namespace", get(m, "namespace")}, {"workload", get(m, "workload")}, {"count", get(m, "count")},
			{"first seen", get(m, "first_seen")}, {"last seen", get(m, "last_seen")}, {"summary", get(m, "summary")}}
		if ev, ok := m["evidence"].([]any); ok {
			for _, e := range ev {
				if em, ok := e.(map[string]any); ok {
					pairs = append(pairs, [2]string{"evidence", get(em, "key")})
				}
			}
		}
		if th, ok := m["threat"].([]any); ok {
			for _, t := range th {
				if tm, ok := t.(map[string]any); ok {
					pairs = append(pairs, [2]string{"technique", get(tm, "framework") + " " + get(tm, "id") + " " + get(tm, "name")})
				}
			}
		}
		if ap, ok := m["approvals"].([]any); ok {
			for _, x := range ap {
				if xm, ok := x.(map[string]any); ok {
					pairs = append(pairs, [2]string{"approval", get(xm, "id") + " " + get(xm, "status")})
				}
			}
		}
		return p.KV(pairs, m)
	}}
	c.AddCommand(ls, show)
	return c
}

func numericID(s string) (string, error) {
	if _, err := strconv.ParseUint(s, 10, 63); err != nil {
		return "", fail(ExitUsage, "%q is not a numeric id", s)
	}
	return s, nil
}

func (a *app) findingsCmd() *cobra.Command {
	c := &cobra.Command{Use: "findings", Short: "List scanner findings"}
	c.AddCommand(a.listCmd("ls", "List findings (Trivy, Grype, CycloneDX, cosign, k8sgpt), most severe first", "/api/v1/findings", func(cmd *cobra.Command, q url.Values) {
		strFlag(cmd, q, "scanner", "scanner", "", "trivy, grype, cyclonedx, cosign, k8sgpt, owasp-cve-lite or drift")
		strFlag(cmd, q, "severity", "severity", "", "critical, high, medium, low or info")
		strFlag(cmd, q, "status", "status", "open", "open, resolved or accepted")
		strFlag(cmd, q, "target", "target", "", "image or resource")
		strFlag(cmd, q, "q", "q", "", "search text")
		intFlag(cmd, q, "limit", "limit", 50, "most findings to return")
	}, []string{"SEVERITY", "SCANNER", "ID", "COMPONENT", "VERSION", "FIXED IN", "TARGET"}, func(m map[string]any) []string {
		id := get(m, "vuln_id")
		if id == "" {
			id = get(m, "title")
		}
		return []string{get(m, "severity"), get(m, "scanner"), id, get(m, "component"), get(m, "version"), get(m, "fixed_version"), get(m, "target")}
	}))
	return c
}

func (a *app) approvalsCmd() *cobra.Command {
	c := &cobra.Command{Use: "approvals", Short: "Review and decide proposed actions"}
	c.AddCommand(a.listCmd("ls", "List approvals", "/api/v1/approvals", func(cmd *cobra.Command, q url.Values) {
		strFlag(cmd, q, "status", "status", "pending", "pending, approved, rejected, expired, executed or failed")
	}, []string{"ID", "STATUS", "LEVEL", "ACTION", "CREATED BY", "EXPIRES"}, func(m map[string]any) []string {
		return []string{get(m, "id"), get(m, "status"), "L" + get(m, "level"), actionText(m["action"]), get(m, "created_by"), get(m, "expires_at")}
	}))
	c.AddCommand(&cobra.Command{Use: "show ID", Short: "Show a proposal with its diff and blast radius", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		id, err := numericID(args[0])
		if err != nil {
			return err
		}
		cl, _, err := a.client(true)
		if err != nil {
			return err
		}
		m, err := a.fetchApproval(cmd.Context(), cl, id)
		if err != nil {
			return err
		}
		p, err := a.env.printer(a.o.output)
		if err != nil {
			return err
		}
		return p.KV(approvalPairs(m), m)
	}})
	for _, verb := range []string{"approve", "reject"} {
		approve := verb == "approve"
		var reason, confirm string
		cmd := &cobra.Command{
			Use: verb + " ID", Short: strings.ToUpper(verb[:1]) + verb[1:] + " a proposal after reading its diff", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				id, err := numericID(args[0])
				if err != nil {
					return err
				}
				conn, _, err := a.resolve(true)
				if err != nil {
					return err
				}
				if conn.Insecure {
					return fail(ExitUsage, "refusing to %s over a connection with TLS verification disabled", verb)
				}
				if approve && len(strings.TrimSpace(reason)) < 3 {
					return fail(ExitUsage, "approving needs a reason: --reason \"...\"")
				}
				cl, err := NewClient(conn)
				if err != nil {
					return err
				}
				m, err := a.fetchApproval(cmd.Context(), cl, id)
				if err != nil {
					return err
				}
				if get(m, "status") != "pending" {
					return fail(ExitError, "proposal %s is already %s", id, Sanitize(get(m, "status")))
				}
				// Show exactly what is being decided, then require a deliberate act.
				fmt.Fprintln(a.env.Stderr, "You are about to "+verb+":")
				for _, kv := range approvalPairs(m) {
					fmt.Fprintf(a.env.Stderr, "  %-14s %s\n", kv[0], strings.ReplaceAll(Sanitize(kv[1]), "\n", "\n                 "))
				}
				if a.env.StdinTTY {
					fmt.Fprintf(a.env.Stderr, "Type %s to %s: ", id, verb)
					line, _ := bufio.NewReader(a.env.Stdin).ReadString('\n')
					if strings.TrimSpace(line) != id {
						return fail(ExitError, "not confirmed; nothing was changed")
					}
				} else if confirm != id {
					return fail(ExitUsage, "not a terminal: repeat the id to confirm that you read the diff: --confirm %s", id)
				}
				var res map[string]any
				if err := cl.JSON(cmd.Context(), http.MethodPost, "/api/v1/approvals/"+id+"/"+verb, nil, map[string]string{"reason": reason}, &res); err != nil {
					return err
				}
				fmt.Fprintf(a.env.Stdout, "Proposal %s is now %s.\n", id, Sanitize(get(res, "status")))
				return nil
			},
		}
		cmd.Flags().StringVar(&reason, "reason", "", "why (required to approve)")
		cmd.Flags().StringVar(&confirm, "confirm", "", "without a terminal, the proposal id again, to confirm you read the diff")
		c.AddCommand(cmd)
	}
	return c
}

func (a *app) fetchApproval(ctx context.Context, cl *Client, id string) (map[string]any, error) {
	var m map[string]any
	return m, cl.JSON(ctx, http.MethodGet, "/api/v1/approvals/"+id, nil, nil, &m)
}

func actionText(v any) string {
	m, _ := v.(map[string]any)
	switch get(m, "type") {
	case "restart_pod":
		return "restart pod " + get(m, "namespace") + "/" + get(m, "pod")
	case "scale_deployment":
		return "scale " + get(m, "namespace") + "/" + get(m, "deployment") + " to " + get(m, "replicas")
	}
	return str(v)
}

func approvalPairs(m map[string]any) [][2]string {
	return [][2]string{{"proposal", get(m, "id")}, {"status", get(m, "status")}, {"level", "L" + get(m, "level")}, {"action", actionText(m["action"])},
		{"rationale", get(m, "rationale")}, {"diff", get(m, "diff")}, {"blast radius", get(m, "blast_radius")},
		{"proposed by", get(m, "created_by")}, {"expires", get(m, "expires_at")}}
}

func (a *app) askCmd() *cobra.Command {
	return &cobra.Command{
		Use: "ask QUESTION", Short: "Ask the assistant; answers cite evidence and can only propose actions", Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cl, err := a.longClient()
			if err != nil {
				return err
			}
			var res struct {
				Answer struct {
					Text     string   `json:"text"`
					Evidence []string `json:"evidence"`
					Runbooks []string `json:"runbooks"`
				} `json:"answer"`
				Model     string `json:"model"`
				Proposals []int  `json:"proposals"`
			}
			if err := cl.JSON(cmd.Context(), http.MethodPost, "/api/v1/ask", nil, map[string]string{"question": strings.Join(args, " ")}, &res); err != nil {
				return err
			}
			p, err := a.env.printer(a.o.output)
			if err != nil {
				return err
			}
			if p.Format != "table" {
				return p.JSON(res)
			}
			fmt.Fprintln(a.env.Stdout, Sanitize(res.Answer.Text))
			for _, e := range res.Answer.Evidence {
				fmt.Fprintf(a.env.Stdout, "  evidence: %s\n", Sanitize(e))
			}
			for _, r := range res.Answer.Runbooks {
				fmt.Fprintf(a.env.Stdout, "  runbook:  %s\n", Sanitize(r))
			}
			for _, id := range res.Proposals {
				fmt.Fprintf(a.env.Stdout, "  proposed action awaiting a person: kubesearch approvals show %d\n", id)
			}
			fmt.Fprintf(a.env.Stdout, "  (AI-generated by %s; check the evidence)\n", Sanitize(res.Model))
			return nil
		},
	}
}

const maxIngest = 64 << 20

func (a *app) ingestCmd() *cobra.Command {
	var target, cluster string
	cmd := &cobra.Command{
		Use: "ingest TYPE FILE", Short: "Send a scanner report: trivy, grype, cyclonedx, cosign, k8sgpt, owasp-cve-lite or drift (FILE - reads standard input)",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			kind := args[0]
			switch kind {
			case "trivy", "grype", "cyclonedx", "cosign", "k8sgpt", "owasp-cve-lite", "drift":
			default:
				return fail(ExitUsage, "unknown report type %q (trivy, grype, cyclonedx, cosign, k8sgpt, owasp-cve-lite, drift)", kind)
			}
			var r io.Reader = a.env.Stdin
			if args[1] != "-" {
				f, err := os.Open(args[1])
				if err != nil {
					return fail(ExitUsage, "%v", err)
				}
				defer f.Close()
				r = f
			}
			data, err := io.ReadAll(io.LimitReader(r, maxIngest+1))
			if err != nil {
				return fail(ExitError, "reading the report: %v", err)
			}
			if len(data) > maxIngest {
				return fail(ExitUsage, "the report is larger than %d MiB", maxIngest>>20)
			}
			cl, _, err := a.client(true)
			if err != nil {
				return err
			}
			q := url.Values{}
			if target != "" {
				q.Set("target", target)
			}
			if cluster != "" {
				q.Set("cluster", cluster)
			}
			var res map[string]any
			if err := cl.JSON(cmd.Context(), http.MethodPost, "/api/v1/ingest/"+kind, q, data, &res); err != nil {
				return err
			}
			p, err := a.env.printer(a.o.output)
			if err != nil {
				return err
			}
			return p.KV([][2]string{{"target", get(res, "target")}, {"new", get(res, "inserted")}, {"updated", get(res, "updated")},
				{"resolved", get(res, "resolved")}, {"alerts", get(res, "alerts")}}, res)
		},
	}
	cmd.Flags().StringVar(&target, "target", "", "the image or resource the report is about (overrides what the report says)")
	cmd.Flags().StringVar(&cluster, "cluster", "", "the cluster the report is about, for per-cluster totals (for example microk8s)")
	return cmd
}
