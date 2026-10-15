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
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
)

// Printer writes results in the chosen format. Every string cell is sanitized.
type Printer struct {
	W      io.Writer
	Format string // table | json | ndjson
}

func (e Env) printer(format string) (*Printer, error) {
	switch format {
	case "":
		format = "table"
		if !e.StdoutTTY {
			format = "ndjson"
		}
	case "table", "json", "ndjson":
	default:
		return nil, fail(ExitUsage, "unknown --output %q (table, json or ndjson)", format)
	}
	return &Printer{W: e.Stdout, Format: format}, nil
}

// Rows prints a list: a table for people, NDJSON (one object per line) or a JSON array for programs.
func (p *Printer) Rows(headers []string, rows [][]string, items []any) error {
	switch p.Format {
	case "json":
		return p.JSON(items)
	case "ndjson":
		enc := json.NewEncoder(p.W)
		for _, it := range items {
			if err := enc.Encode(it); err != nil {
				return err
			}
		}
		return nil
	}
	tw := tabwriter.NewWriter(p.W, 0, 8, 2, ' ', 0)
	fmt.Fprintln(tw, strings.Join(headers, "\t"))
	for _, r := range rows {
		clean := make([]string, len(r))
		for i, c := range r {
			clean[i] = Truncate(c, 90)
		}
		fmt.Fprintln(tw, strings.Join(clean, "\t"))
	}
	return tw.Flush()
}

func (p *Printer) JSON(v any) error {
	enc := json.NewEncoder(p.W)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// KV prints one object as aligned key/value lines (or JSON when a program is reading).
func (p *Printer) KV(pairs [][2]string, obj any) error {
	if p.Format != "table" {
		return p.JSON(obj)
	}
	tw := tabwriter.NewWriter(p.W, 0, 8, 2, ' ', 0)
	for _, kv := range pairs {
		fmt.Fprintf(tw, "%s\t%s\n", kv[0], Sanitize(kv[1]))
	}
	return tw.Flush()
}

func str(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		if x == float64(int64(x)) {
			return fmt.Sprintf("%d", int64(x))
		}
		return fmt.Sprintf("%g", x)
	case bool:
		return fmt.Sprintf("%t", x)
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func get(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return str(v)
		}
	}
	return ""
}
