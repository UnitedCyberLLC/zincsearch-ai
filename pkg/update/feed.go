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

package update

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Security describes a release that fixes known vulnerabilities.
type Security struct {
	Severity string   `json:"severity"` // critical | high | medium | low
	CVEs     []string `json:"cves"`
	Summary  string   `json:"summary,omitempty"`
}

// Release is one entry of the feed. Every string is shown as plain text.
type Release struct {
	Version  string    `json:"version"`
	Date     string    `json:"date"`
	Title    string    `json:"title"`
	Notes    []string  `json:"notes"`
	Security *Security `json:"security,omitempty"`
}

// Feed is the release feed document.
type Feed struct {
	Product          string    `json:"product"`
	MinimumSupported string    `json:"minimum_supported"`
	Releases         []Release `json:"releases"`
}

const (
	maxFeedBytes = 512 << 10
	maxReleases  = 200
	maxNotes     = 50
	maxText      = 600
)

// ParseFeed reads and validates a feed. Anything unexpected is an error rather than being quietly dropped, because a
// feed decides whether the console tells people a security update is required.
func ParseFeed(data []byte) (*Feed, error) {
	if len(data) > maxFeedBytes {
		return nil, errors.New("feed is too large")
	}
	var f Feed
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("feed is not valid: %w", err)
	}
	if f.Product != "kubesearch-ai" {
		return nil, errors.New("feed is for a different product")
	}
	if _, ok := ParseVersion(f.MinimumSupported); !ok {
		return nil, errors.New("feed minimum_supported is not a version")
	}
	if len(f.Releases) == 0 || len(f.Releases) > maxReleases {
		return nil, errors.New("feed has no releases or too many")
	}
	seen := map[string]bool{}
	for i := range f.Releases {
		r := &f.Releases[i]
		v, ok := ParseVersion(r.Version)
		if !ok || seen[v.String()] {
			return nil, fmt.Errorf("release %q has a bad or repeated version", r.Version)
		}
		seen[v.String()] = true
		r.Version = v.String()
		if len(r.Notes) > maxNotes {
			return nil, fmt.Errorf("release %s has too many notes", r.Version)
		}
		for _, s := range append([]string{r.Title, r.Date}, r.Notes...) {
			if !utf8.ValidString(s) || len(s) > maxText {
				return nil, fmt.Errorf("release %s has a text that is too long or not UTF-8", r.Version)
			}
		}
		if r.Security != nil {
			switch r.Security.Severity {
			case "critical", "high", "medium", "low":
			default:
				return nil, fmt.Errorf("release %s has an unknown security severity", r.Version)
			}
			if len(r.Security.CVEs) == 0 || len(r.Security.CVEs) > 100 {
				return nil, fmt.Errorf("release %s lists no CVEs or too many", r.Version)
			}
			for _, c := range r.Security.CVEs {
				if !cveID(c) {
					return nil, fmt.Errorf("release %s lists %q, which is not a CVE id", r.Version, c)
				}
			}
			if len(r.Security.Summary) > maxText {
				return nil, fmt.Errorf("release %s security summary is too long", r.Version)
			}
		}
	}
	sort.Slice(f.Releases, func(i, j int) bool {
		a, _ := ParseVersion(f.Releases[i].Version)
		b, _ := ParseVersion(f.Releases[j].Version)
		return a.Compare(b) > 0 // newest first
	})
	return &f, nil
}

func cveID(s string) bool {
	if !strings.HasPrefix(s, "CVE-") {
		return false
	}
	parts := strings.Split(s[4:], "-")
	if len(parts) != 2 || len(parts[0]) != 4 || len(parts[1]) < 4 || len(parts[1]) > 10 {
		return false
	}
	for _, p := range parts {
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// Merge returns a feed with the releases of both (the newer feed wins on a repeated version) and the stricter minimum.
func Merge(base, extra *Feed) *Feed {
	if extra == nil {
		return base
	}
	out := &Feed{Product: base.Product, MinimumSupported: base.MinimumSupported}
	bm, _ := ParseVersion(base.MinimumSupported)
	if em, ok := ParseVersion(extra.MinimumSupported); ok && em.Compare(bm) > 0 {
		out.MinimumSupported = extra.MinimumSupported
	}
	by := map[string]Release{}
	for _, r := range base.Releases {
		by[r.Version] = r
	}
	for _, r := range extra.Releases {
		by[r.Version] = r
	}
	for _, r := range by {
		out.Releases = append(out.Releases, r)
	}
	sort.Slice(out.Releases, func(i, j int) bool {
		a, _ := ParseVersion(out.Releases[i].Version)
		b, _ := ParseVersion(out.Releases[j].Version)
		return a.Compare(b) > 0
	})
	return out
}

// Update states, ordered by how urgent they are.
const (
	StateUpToDate       = "up_to_date"
	StateAvailable      = "update_available"
	StateRequired       = "update_required"          // the running version is below the minimum supported version
	StateSecurity       = "security_update_required" // a newer release fixes CVEs
	StateUnknownVersion = "unknown_version"
)

// SecuritySummary is what the banner shows.
type SecuritySummary struct {
	Required bool     `json:"required"`
	Severity string   `json:"severity,omitempty"`
	CVEs     []string `json:"cves"`
	Versions []string `json:"versions"`
	Summary  string   `json:"summary,omitempty"`
}

// Status is the outcome of comparing a running version with a feed.
type Status struct {
	State            string          `json:"state"`
	Current          string          `json:"current"`
	Latest           string          `json:"latest"`
	MinimumSupported string          `json:"minimum_supported"`
	Newer            []Release       `json:"newer"`
	Security         SecuritySummary `json:"security"`
}

var severityRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// Evaluate compares current with the feed. A build whose version cannot be read (an untagged development build) is
// reported as such rather than guessed at.
func Evaluate(current string, f *Feed) Status {
	st := Status{Current: current, MinimumSupported: f.MinimumSupported, Newer: []Release{}, Security: SecuritySummary{CVEs: []string{}, Versions: []string{}}}
	if len(f.Releases) > 0 {
		st.Latest = f.Releases[0].Version
	}
	cur, ok := ParseVersion(current)
	if !ok {
		st.State = StateUnknownVersion
		return st
	}
	cves := map[string]bool{}
	for _, r := range f.Releases {
		v, _ := ParseVersion(r.Version)
		if v.Compare(cur) <= 0 {
			continue
		}
		st.Newer = append(st.Newer, r)
		if r.Security != nil {
			st.Security.Required = true
			st.Security.Versions = append(st.Security.Versions, r.Version)
			if severityRank[r.Security.Severity] > severityRank[st.Security.Severity] {
				st.Security.Severity = r.Security.Severity
			}
			if st.Security.Summary == "" {
				st.Security.Summary = r.Security.Summary
			}
			for _, c := range r.Security.CVEs {
				if !cves[c] {
					cves[c] = true
					st.Security.CVEs = append(st.Security.CVEs, c)
				}
			}
		}
	}
	min, _ := ParseVersion(f.MinimumSupported)
	switch {
	case st.Security.Required:
		st.State = StateSecurity
	case cur.Compare(min) < 0:
		st.State = StateRequired
	case len(st.Newer) > 0:
		st.State = StateAvailable
	default:
		st.State = StateUpToDate
	}
	return st
}
