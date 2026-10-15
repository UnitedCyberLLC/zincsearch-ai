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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Frequencies the console offers. These are the only two.
const (
	Daily   = "daily"
	Monthly = "monthly"
)

// Interval is how long to wait between checks for a frequency.
func Interval(freq string) time.Duration {
	if freq == Monthly {
		return 30 * 24 * time.Hour
	}
	return 24 * time.Hour
}

// State is what is remembered between runs, in one small file.
type State struct {
	Frequency string     `json:"frequency"`
	CheckedAt *time.Time `json:"checked_at,omitempty"`
	Error     string     `json:"error,omitempty"`
	Remote    *Feed      `json:"remote,omitempty"`   // the last remote feed that verified
	Verified  bool       `json:"verified,omitempty"` // whether Remote verified against the public key
}

// Checker fetches the optional remote feed on a schedule and answers "is this build current".
type Checker struct {
	Current  string
	Baseline *Feed
	FeedURL  string // empty: no remote feed, only the releases built into this version
	PubKey   []byte // verifies <FeedURL>.sig
	Path     string // where State is kept
	Client   *http.Client
	Now      func() time.Time

	mu    sync.Mutex
	state State
	last  time.Time // last manual check, to rate-limit them
}

// NewChecker loads the saved state (a missing or unreadable file means defaults).
func NewChecker(current string, baseline *Feed, feedURL string, pubKey []byte, path string) *Checker {
	c := &Checker{
		Current: current, Baseline: baseline, FeedURL: feedURL, PubKey: pubKey, Path: path,
		Client: &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		Now:    time.Now,
	}
	c.state.Frequency = Daily
	if b, err := os.ReadFile(path); err == nil {
		var s State
		if json.Unmarshal(b, &s) == nil && (s.Frequency == Daily || s.Frequency == Monthly) {
			c.state = s
		}
	}
	return c
}

// ErrBadFrequency is returned for anything other than daily or monthly.
var ErrBadFrequency = errors.New("frequency must be daily or monthly")

// SetFrequency saves the schedule.
func (c *Checker) SetFrequency(freq string) error {
	if freq != Daily && freq != Monthly {
		return ErrBadFrequency
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.state.Frequency = freq
	return c.saveLocked()
}

func (c *Checker) saveLocked() error {
	if c.Path == "" {
		return nil
	}
	b, _ := json.MarshalIndent(c.state, "", "  ")
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o700); err != nil {
		return err
	}
	tmp := c.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.Path)
}

// Due reports whether a scheduled check should run now.
func (c *Checker) Due() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.FeedURL == "" {
		return false
	}
	return c.state.CheckedAt == nil || c.Now().Sub(*c.state.CheckedAt) >= Interval(c.state.Frequency)
}

// ErrTooSoon is returned when a manual check is requested again within a minute.
var ErrTooSoon = errors.New("a check ran less than a minute ago")

// ErrNoFeed is returned when there is no remote feed to check.
var ErrNoFeed = errors.New("no release feed is configured (ZINC_UPDATE_FEED_URL)")

// CheckNow fetches and verifies the remote feed. manual checks are rate-limited.
func (c *Checker) CheckNow(ctx context.Context, manual bool) error {
	c.mu.Lock()
	if c.FeedURL == "" {
		c.mu.Unlock()
		return ErrNoFeed
	}
	if manual && !c.last.IsZero() && c.Now().Sub(c.last) < time.Minute {
		c.mu.Unlock()
		return ErrTooSoon
	}
	c.last = c.Now()
	c.mu.Unlock()

	feed, err := c.fetch(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.Now()
	c.state.CheckedAt = &now
	if err != nil {
		c.state.Error = err.Error() // the last good remote feed is kept: an outage must not clear a security notice
	} else {
		c.state.Error, c.state.Remote, c.state.Verified = "", feed, true
	}
	_ = c.saveLocked()
	return err
}

func allowedURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil, errors.New("the feed URL is not valid")
	}
	if u.Scheme == "https" {
		return u, nil
	}
	if u.Scheme == "http" {
		if ip := net.ParseIP(u.Hostname()); (ip != nil && ip.IsLoopback()) || u.Hostname() == "localhost" {
			return u, nil
		}
	}
	return nil, errors.New("the feed URL must be https")
}

func (c *Checker) get(ctx context.Context, raw string) ([]byte, error) {
	u, err := allowedURL(raw)
	if err != nil {
		return nil, err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Header.Set("User-Agent", "kubesearch-ai/"+c.Current)
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, errors.New("the release feed could not be reached")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the release feed answered HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes+1))
	if err != nil || len(b) > maxFeedBytes {
		return nil, errors.New("the release feed is unreadable or too large")
	}
	return b, nil
}

func (c *Checker) fetch(ctx context.Context) (*Feed, error) {
	body, err := c.get(ctx, c.FeedURL)
	if err != nil {
		return nil, err
	}
	sig, err := c.get(ctx, c.FeedURL+".sig")
	if err != nil {
		return nil, errors.New("the release feed has no signature: " + err.Error())
	}
	if err := VerifyCosignBlob(c.PubKey, body, string(sig)); err != nil {
		return nil, errors.New("the release feed is not signed by the expected key: " + err.Error())
	}
	return ParseFeed(body)
}

// Snapshot is everything the About page shows about updates.
type Snapshot struct {
	Status
	Source         string     `json:"source"` // embedded | remote
	FeedConfigured bool       `json:"feed_configured"`
	Verified       bool       `json:"verified"`
	CheckedAt      *time.Time `json:"checked_at,omitempty"`
	NextCheckAt    *time.Time `json:"next_check_at,omitempty"`
	Error          string     `json:"error,omitempty"`
	Frequency      string     `json:"frequency"`
	Releases       []Release  `json:"releases"`
}

// Snapshot evaluates the running version against the baseline plus the last verified remote feed.
func (c *Checker) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	feed, source := c.Baseline, "embedded"
	if c.state.Remote != nil {
		feed, source = Merge(c.Baseline, c.state.Remote), "remote"
	}
	s := Snapshot{Status: Evaluate(c.Current, feed), Source: source, FeedConfigured: c.FeedURL != "", Verified: c.state.Verified,
		CheckedAt: c.state.CheckedAt, Error: c.state.Error, Frequency: c.state.Frequency, Releases: feed.Releases}
	if c.FeedURL != "" && c.state.CheckedAt != nil {
		n := c.state.CheckedAt.Add(Interval(c.state.Frequency))
		s.NextCheckAt = &n
	}
	return s
}

// Run checks when due, once an hour, until ctx ends.
func (c *Checker) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if c.Due() {
			_ = c.CheckNow(ctx, false)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
