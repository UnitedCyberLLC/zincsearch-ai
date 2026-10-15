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
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

// opts are the flags every command shares.
type opts struct {
	server, ctxName, output, caFile string
	insecure, noBanner              bool
	timeout                         time.Duration
}

type app struct {
	env Env
	o   opts
}

// Main runs the CLI and returns the process exit code.
func Main(ctx context.Context, env Env, args []string) int {
	root := NewRoot(env)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	if err != nil {
		code := exitCode(err)
		if code == ExitError && isUsageErr(err) {
			code = ExitUsage
		}
		if ctx.Err() == nil || code != ExitError {
			fmt.Fprintln(env.Stderr, "kubesearch: "+Sanitize(err.Error()))
		}
		return code
	}
	return ExitOK
}

func isUsageErr(err error) bool {
	m := err.Error()
	for _, p := range []string{"unknown command", "unknown flag", "unknown shorthand flag", "required flag", "accepts ", "invalid argument", "flag needs an argument"} {
		if strings.Contains(m, p) {
			return true
		}
	}
	return false
}

func NewRoot(env Env) *cobra.Command {
	a := &app{env: env}
	root := &cobra.Command{
		Use:           "kubesearch",
		Short:         "Search logs, triage alerts and approve proposals on a KubeSearch AI server",
		SilenceUsage:  true,
		SilenceErrors: true,
		// A bad --output is a usage error whatever the command; do not make a request first.
		PersistentPreRunE: func(*cobra.Command, []string) error {
			switch a.o.output {
			case "", "table", "json", "ndjson":
				return nil
			}
			return fail(ExitUsage, "unknown --output %q (table, json or ndjson)", a.o.output)
		},
	}
	root.SetOut(env.Stdout)
	root.SetErr(env.Stderr)
	f := root.PersistentFlags()
	f.StringVar(&a.o.server, "server", "", "server URL (default: the current context, or KUBESEARCH_SERVER)")
	f.StringVar(&a.o.ctxName, "context", "", "use this saved context")
	f.StringVarP(&a.o.output, "output", "o", "", "table, json or ndjson (default: table on a terminal, ndjson when piped)")
	f.StringVar(&a.o.caFile, "ca-file", "", "trust this CA certificate (PEM) for the server")
	f.BoolVar(&a.o.insecure, "insecure", false, "skip TLS verification. Refused for approve and reject")
	f.BoolVar(&a.o.noBanner, "no-banner", false, "never print the banner")
	f.DurationVar(&a.o.timeout, "timeout", 30*time.Second, "per-request timeout (ask and summarize wait longer)")
	root.AddCommand(a.versionCmd(), a.loginCmd(), a.logoutCmd(), a.contextCmd(), a.statusCmd(), a.logsCmd(),
		a.alertsCmd(), a.findingsCmd(), a.approvalsCmd(), a.askCmd(), a.ingestCmd(), a.doctorCmd(), a.sbomCmd())
	return root
}

// resolve works out which server to talk to and with which token.
func (a *app) resolve(needToken bool) (Conn, string, error) {
	cfg, err := LoadConfig(a.env.ConfigDir)
	if err != nil {
		return Conn{}, "", fail(ExitError, "%v", err)
	}
	name := a.o.ctxName
	if name == "" {
		name = cfg.Current
	}
	c := Conn{Timeout: a.o.timeout, CAFile: a.o.caFile, Insecure: a.o.insecure}
	if saved, ok := cfg.Contexts[name]; ok {
		c.Server = saved.Server
		if c.CAFile == "" {
			c.CAFile = saved.CAFile
		}
		c.Insecure = c.Insecure || saved.Insecure
	} else if a.o.ctxName != "" {
		return Conn{}, "", fail(ExitUsage, "no saved context %q (see: kubesearch context ls)", a.o.ctxName)
	}
	if v := a.env.Getenv("KUBESEARCH_SERVER"); v != "" && a.o.server == "" {
		c.Server = v
	}
	if a.o.server != "" {
		c.Server = a.o.server
	}
	if c.Server == "" {
		return Conn{}, "", fail(ExitUsage, "no server. Run: kubesearch login --server https://HOST")
	}
	if name == "" {
		name = contextName(c.Server)
	}
	if t := a.env.Getenv("KUBESEARCH_TOKEN"); t != "" {
		c.Token = strings.TrimSpace(t)
	} else if t, err := a.env.Keyring.Get(name); err == nil {
		c.Token = t
	}
	if needToken && c.Token == "" {
		return Conn{}, "", fail(ExitUnauthorized, "not signed in to %s. Run: kubesearch login", c.Server)
	}
	if c.Insecure {
		warnInsecure(a.env.Stderr)
	}
	return c, name, nil
}

func (a *app) client(needToken bool) (*Client, string, error) {
	c, name, err := a.resolve(needToken)
	if err != nil {
		return nil, "", err
	}
	cl, err := NewClient(c)
	return cl, name, err
}

// longClient is a client whose timeout fits a model call.
func (a *app) longClient() (*Client, error) {
	c, _, err := a.resolve(true)
	if err != nil {
		return nil, err
	}
	if c.Timeout < 10*time.Minute {
		c.Timeout = 10 * time.Minute
	}
	return NewClient(c)
}
