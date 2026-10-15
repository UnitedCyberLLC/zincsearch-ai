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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// Version is set at build time: -ldflags "-X github.com/zincsearch/zincsearch/internal/cli.Version=v0.1.0".
var Version = "dev"

func (a *app) showBanner() bool {
	return a.env.StdoutTTY && a.env.Getenv("NO_COLOR") == "" && !a.o.noBanner
}

func (a *app) versionCmd() *cobra.Command {
	return &cobra.Command{
		Use: "version", Short: "Print the CLI version",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if a.showBanner() {
				fmt.Fprint(a.env.Stdout, Banner())
			}
			fmt.Fprintf(a.env.Stdout, "kubesearch %s\n", Version)
			return nil
		},
	}
}

type session struct {
	Validated bool `json:"validated"`
	User      struct {
		ID   string `json:"_id"`
		Name string `json:"name"`
		Role string `json:"role"`
	} `json:"user"`
	Method string `json:"method"`
	Scope  string `json:"scope"`
}

func (a *app) loginCmd() *cobra.Command {
	var name, user, scope string
	var days int
	var tokenStdin, printToken bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in to a server and store an API token in the OS keyring",
		Long: "Two ways to sign in:\n" +
			"  kubesearch login --server https://HOST --user alice      exchanges your password for a scoped API token\n" +
			"  echo $TOKEN | kubesearch login --server https://HOST --token-stdin   stores a token you already have\n" +
			"The password is used once and never stored. Tokens go in the OS keyring, never in a file.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			server := a.o.server
			if server == "" {
				server = a.env.Getenv("KUBESEARCH_SERVER")
			}
			if server == "" {
				return fail(ExitUsage, "give --server https://HOST")
			}
			if name == "" {
				name = contextName(server)
			}
			if a.o.insecure {
				warnInsecure(a.env.Stderr)
			}
			anon, err := NewClient(Conn{Server: server, CAFile: a.o.caFile, Insecure: a.o.insecure, Timeout: a.o.timeout})
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			var token string
			switch {
			case tokenStdin:
				line, _ := bufio.NewReader(a.env.Stdin).ReadString('\n')
				token = strings.TrimSpace(line)
				if token == "" {
					return fail(ExitUsage, "no token on standard input")
				}
			case user != "":
				pw := a.env.Getenv("KUBESEARCH_PASSWORD")
				if pw == "" {
					if !a.env.StdinTTY {
						return fail(ExitUsage, "no terminal to ask for the password; set KUBESEARCH_PASSWORD or use --token-stdin")
					}
					if pw, err = a.env.ReadPassword(); err != nil {
						return fail(ExitError, "could not read the password")
					}
				}
				host, _ := os.Hostname()
				var created struct {
					Token string `json:"token"`
					Info  struct {
						ID        string `json:"id"`
						Scope     string `json:"scope"`
						ExpiresAt string `json:"expires_at"`
					} `json:"info"`
				}
				basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pw))
				r, err := anon.Do(ctx, http.MethodPost, "/api/tokens", nil,
					map[string]any{"name": "kubesearch-cli on " + Truncate(host, 40), "scope": scope, "ttl_hours": days * 24},
					map[string]string{"Authorization": basic})
				pw = ""
				if err != nil {
					return err
				}
				if r.Status == http.StatusUnauthorized {
					return fail(ExitUnauthorized, "wrong user or password")
				}
				if err := statusError(r); err != nil {
					return err
				}
				if err := json.Unmarshal(r.Body, &created); err != nil || created.Token == "" {
					return fail(ExitError, "the server did not return a token")
				}
				token = created.Token
			default:
				return fail(ExitUsage, "give --user NAME or --token-stdin")
			}

			authed, err := NewClient(Conn{Server: server, Token: token, CAFile: a.o.caFile, Insecure: a.o.insecure, Timeout: a.o.timeout})
			if err != nil {
				return err
			}
			var s session
			if err := authed.JSON(ctx, http.MethodGet, "/api/session", nil, nil, &s); err != nil {
				return err
			}
			if s.Method != "token" {
				return fail(ExitUnauthorized, "that is not an API token")
			}
			stored := true
			if err := a.env.Keyring.Set(name, token); err != nil {
				stored = false
				if !printToken {
					return fail(ExitError, "cannot store the token: the OS keyring is unavailable (%v).\nUse KUBESEARCH_TOKEN in this shell instead, or re-run with --print-token and keep the output safe", err)
				}
			}
			cfg, err := LoadConfig(a.env.ConfigDir)
			if err != nil {
				return fail(ExitError, "%v", err)
			}
			cfg.Contexts[name] = Context{Server: server, CAFile: a.o.caFile, Insecure: a.o.insecure, User: s.User.ID}
			cfg.Current = name
			if err := cfg.Save(a.env.ConfigDir); err != nil {
				return fail(ExitError, "cannot save the config: %v", err)
			}
			if a.showBanner() {
				fmt.Fprint(a.env.Stdout, Banner())
			}
			fmt.Fprintf(a.env.Stdout, "Signed in to %s as %s (role %s, token scope %s)", Sanitize(server), Sanitize(s.User.ID), Sanitize(s.User.Role), Sanitize(s.Scope))
			if stored {
				fmt.Fprintf(a.env.Stdout, ". Token stored in the OS keyring for context %q.\n", name)
			} else {
				fmt.Fprintln(a.env.Stdout, ".")
			}
			if printToken {
				fmt.Fprintln(a.env.Stdout, token)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "context name (default: derived from the server)")
	cmd.Flags().StringVar(&user, "user", "", "user ID to sign in with a password")
	cmd.Flags().StringVar(&scope, "scope", "read", "token scope: read, approve or ingest")
	cmd.Flags().IntVar(&days, "days", 30, "token lifetime in days")
	cmd.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read an existing API token from standard input")
	cmd.Flags().BoolVar(&printToken, "print-token", false, "also print the token (for machines without a keyring); keep it secret")
	return cmd
}

func (a *app) logoutCmd() *cobra.Command {
	return &cobra.Command{
		Use: "logout", Short: "Forget the stored token for the current context", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cfg, err := LoadConfig(a.env.ConfigDir)
			if err != nil {
				return fail(ExitError, "%v", err)
			}
			name := a.o.ctxName
			if name == "" {
				name = cfg.Current
			}
			if name == "" {
				return fail(ExitUsage, "no current context")
			}
			if err := a.env.Keyring.Delete(name); err != nil {
				return fail(ExitError, "cannot remove the token from the keyring: %v", err)
			}
			fmt.Fprintf(a.env.Stdout, "Removed the stored token for %q. The token itself stays valid until it expires; revoke it under API tokens in the console to end it now.\n", name)
			return nil
		},
	}
}

func (a *app) contextCmd() *cobra.Command {
	c := &cobra.Command{Use: "context", Short: "List, switch and remove saved servers"}
	c.AddCommand(&cobra.Command{Use: "ls", Short: "List contexts", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		cfg, err := LoadConfig(a.env.ConfigDir)
		if err != nil {
			return fail(ExitError, "%v", err)
		}
		p, err := a.env.printer(a.o.output)
		if err != nil {
			return err
		}
		var rows [][]string
		var items []any
		for _, n := range cfg.Names() {
			cur := ""
			if n == cfg.Current {
				cur = "*"
			}
			ctx := cfg.Contexts[n]
			rows = append(rows, []string{cur, n, ctx.Server, ctx.User})
			items = append(items, map[string]any{"name": n, "current": n == cfg.Current, "server": ctx.Server, "user": ctx.User})
		}
		return p.Rows([]string{"", "NAME", "SERVER", "USER"}, rows, items)
	}})
	c.AddCommand(&cobra.Command{Use: "use NAME", Short: "Make a context current", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := LoadConfig(a.env.ConfigDir)
		if err != nil {
			return fail(ExitError, "%v", err)
		}
		if _, ok := cfg.Contexts[args[0]]; !ok {
			return fail(ExitNotFound, "no context %q", args[0])
		}
		cfg.Current = args[0]
		if err := cfg.Save(a.env.ConfigDir); err != nil {
			return fail(ExitError, "%v", err)
		}
		fmt.Fprintf(a.env.Stdout, "Now using %q\n", args[0])
		return nil
	}})
	c.AddCommand(&cobra.Command{Use: "rm NAME", Short: "Remove a context and its stored token", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		cfg, err := LoadConfig(a.env.ConfigDir)
		if err != nil {
			return fail(ExitError, "%v", err)
		}
		if _, ok := cfg.Contexts[args[0]]; !ok {
			return fail(ExitNotFound, "no context %q", args[0])
		}
		delete(cfg.Contexts, args[0])
		if cfg.Current == args[0] {
			cfg.Current = ""
		}
		_ = a.env.Keyring.Delete(args[0])
		if err := cfg.Save(a.env.ConfigDir); err != nil {
			return fail(ExitError, "%v", err)
		}
		fmt.Fprintf(a.env.Stdout, "Removed %q\n", args[0])
		return nil
	}})
	return c
}

func (a *app) statusCmd() *cobra.Command {
	return &cobra.Command{
		Use: "status", Short: "Server health: ingest, core service, autonomy level", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cl, _, err := a.client(true)
			if err != nil {
				return err
			}
			var st map[string]any
			if err := cl.JSON(cmd.Context(), http.MethodGet, "/api/status", nil, nil, &st); err != nil {
				return err
			}
			core := map[string]any{}
			_ = cl.JSON(cmd.Context(), http.MethodGet, "/api/v1/status", nil, nil, &core) // optional: the core service may be down
			p, err := a.env.printer(a.o.output)
			if err != nil {
				return err
			}
			ing, _ := st["ingest"].(map[string]any)
			cs, _ := st["core"].(map[string]any)
			pairs := [][2]string{
				{"status", get(st, "status")},
				{"version", get(st, "version")},
				{"uptime", (time.Duration(int64(num(st["uptime_seconds"]))) * time.Second).String()},
				{"indexes", get(st, "indexes")},
				{"ingest", get(ing, "state") + ageText(ing)},
				{"core service", get(cs, "state")},
			}
			if reasons, ok := st["reasons"].([]any); ok {
				for _, r := range reasons {
					pairs = append(pairs, [2]string{"reason", str(r)})
				}
			}
			if len(core) > 0 {
				oll, _ := core["ollama"].(map[string]any)
				pairs = append(pairs, [2]string{"autonomy", get(core, "autonomy") + " (execute: " + get(core, "l3_execute") + ")"},
					[2]string{"ollama", map[bool]string{true: "reachable", false: "unreachable"}[oll["reachable"] == true]},
					[2]string{"alerts / findings", get(core, "alerts") + " / " + get(core, "findings")})
			}
			st["core_status"] = core
			return p.KV(pairs, st)
		},
	}
}

func num(v any) float64 { f, _ := v.(float64); return f }

func ageText(ing map[string]any) string {
	if ing == nil || ing["age_seconds"] == nil {
		return ""
	}
	return fmt.Sprintf(" (last event %s ago)", (time.Duration(int64(num(ing["age_seconds"]))) * time.Second).String())
}

func (a *app) doctorCmd() *cobra.Command {
	return &cobra.Command{
		Use: "doctor", Short: "Check the connection, TLS, sign-in and clock", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			failed := false
			say := func(level, format string, args ...any) {
				if level == "FAIL" {
					failed = true
				}
				fmt.Fprintf(a.env.Stdout, "%-4s  %s\n", level, fmt.Sprintf(format, args...))
			}
			conn, name, err := a.resolve(false)
			if err != nil {
				say("FAIL", "%s", Sanitize(err.Error()))
				return fail(ExitError, "doctor found problems")
			}
			say("PASS", "context %q, server %s", name, Sanitize(conn.Server))
			u, _ := url.Parse(conn.Server)
			switch {
			case u.Scheme != "https" && u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1":
				say("WARN", "the connection is not encrypted (http). Tokens cross the network in clear text")
			case conn.Insecure:
				say("WARN", "TLS verification is disabled")
			case u.Scheme == "https":
				say("PASS", "https with certificate verification")
			}
			cl, err := NewClient(conn)
			if err != nil {
				say("FAIL", "%s", Sanitize(err.Error()))
				return fail(ExitError, "doctor found problems")
			}
			ctx := cmd.Context()
			r, err := cl.Do(ctx, http.MethodGet, "/healthz", nil, nil, nil)
			if err != nil || r.Status != 200 {
				say("FAIL", "server not reachable or not healthy (/healthz)")
				return fail(ExitUnreachable, "doctor found problems")
			}
			say("PASS", "server answers /healthz")
			if d := r.Header.Get("Date"); d != "" {
				if t, err := http.ParseTime(d); err == nil {
					skew := a.env.Now().Sub(t)
					if skew < 0 {
						skew = -skew
					}
					if skew > 60*time.Second {
						say("WARN", "this machine's clock differs from the server's by %s; signed identities and token expiry assume close clocks", skew.Round(time.Second))
					} else {
						say("PASS", "clock within %s of the server", skew.Round(time.Second))
					}
				}
			}
			if conn.Token == "" {
				say("FAIL", "not signed in. Run: kubesearch login")
			} else {
				var s session
				if err := cl.JSON(ctx, http.MethodGet, "/api/session", nil, nil, &s); err != nil {
					say("FAIL", "sign-in: %s", Sanitize(err.Error()))
				} else {
					say("PASS", "signed in as %s (token scope %s)", Sanitize(s.User.ID), Sanitize(s.Scope))
					var st map[string]any
					if err := cl.JSON(ctx, http.MethodGet, "/api/status", nil, nil, &st); err == nil {
						lvl := map[string]string{"ok": "PASS", "degraded": "WARN", "critical": "FAIL"}[get(st, "status")]
						if lvl == "" {
							lvl = "WARN"
						}
						say(lvl, "server status: %s", Sanitize(get(st, "status")))
					}
				}
			}
			if failed {
				return fail(ExitError, "doctor found problems")
			}
			return nil
		},
	}
}

func (a *app) sbomCmd() *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use: "sbom", Short: "Show or save the server's signed bill of materials", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			cl, _, err := a.client(true)
			if err != nil {
				return err
			}
			r, err := cl.Do(cmd.Context(), http.MethodGet, "/api/sbom", nil, nil, nil)
			if err != nil {
				return err
			}
			if err := statusError(r); err != nil {
				return err
			}
			var bom struct {
				BomFormat, SpecVersion, SerialNumber string
				Version                              int
				Metadata                             struct{ Timestamp string }
				Components                           []json.RawMessage
			}
			if err := json.Unmarshal(r.Body, &bom); err != nil {
				return fail(ExitError, "the server did not return a CycloneDX document")
			}
			if out != "" {
				if err := os.WriteFile(out, r.Body, 0o644); err != nil {
					return fail(ExitError, "%v", err)
				}
				for suffix, path := range map[string]string{".sig": "/api/sbom/signature"} {
					if s, err := cl.Do(cmd.Context(), http.MethodGet, path, nil, nil, nil); err == nil && s.Status == 200 {
						_ = os.WriteFile(out+suffix, s.Body, 0o644)
					}
				}
				fmt.Fprintf(a.env.Stdout, "Saved %s and %s.sig. Verify with: cosign verify-blob --key <public key> --signature %s.sig %s\n", out, out, out, out)
			}
			p, err := a.env.printer(a.o.output)
			if err != nil {
				return err
			}
			return p.KV([][2]string{
				{"format", bom.BomFormat + " " + bom.SpecVersion},
				{"serial", bom.SerialNumber},
				{"version", fmt.Sprint(bom.Version)},
				{"timestamp", bom.Metadata.Timestamp},
				{"components", fmt.Sprint(len(bom.Components))},
			}, map[string]any{"format": bom.BomFormat, "specVersion": bom.SpecVersion, "serialNumber": bom.SerialNumber, "version": bom.Version, "timestamp": bom.Metadata.Timestamp, "components": len(bom.Components)})
		},
	}
	cmd.Flags().StringVar(&out, "out", "", "save the BOM (and its .sig) to this file")
	return cmd
}

var _ = context.Background
