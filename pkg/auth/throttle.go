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

package auth

import (
	"strings"
	"sync"
	"time"
)

// Throttle limits failed sign-ins. A password can be guessed against one user from many addresses, or against
// many users from one address, so both are counted. A successful sign-in clears that user's count (not the
// address's). The counters are in memory: a restart forgives everyone, the same trade-off as sessions.
type Throttle struct {
	mu       sync.Mutex
	max      int
	window   time.Duration
	failures map[string][]time.Time
	now      func() time.Time
}

const maxThrottleKeys = 20000

// NewThrottle allows max failures per key in each window.
func NewThrottle(max int, window time.Duration) *Throttle {
	return &Throttle{max: max, window: window, failures: map[string][]time.Time{}, now: time.Now}
}

// LoginThrottle is the one used by the sign-in handler: 10 failures in 5 minutes, per user and per address.
var LoginThrottle = NewThrottle(10, 5*time.Minute)

func keys(user, ip string) []string {
	return []string{"u:" + strings.ToLower(strings.TrimSpace(user)), "i:" + ip}
}

func (t *Throttle) prune(k string, now time.Time) []time.Time {
	kept := t.failures[k][:0]
	for _, f := range t.failures[k] {
		if now.Sub(f) < t.window {
			kept = append(kept, f)
		}
	}
	if len(kept) == 0 {
		delete(t.failures, k)
		return nil
	}
	t.failures[k] = kept
	return kept
}

// Blocked reports whether this user or address is over its limit, and how long until the oldest failure expires.
func (t *Throttle) Blocked(user, ip string) (bool, time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	var wait time.Duration
	blocked := false
	for _, k := range keys(user, ip) {
		fs := t.prune(k, now)
		if len(fs) >= t.max {
			blocked = true
			if w := t.window - now.Sub(fs[0]); w > wait {
				wait = w
			}
		}
	}
	return blocked, wait
}

// Fail records a failed attempt.
func (t *Throttle) Fail(user, ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if len(t.failures) >= maxThrottleKeys { // bounded memory: drop everything that has expired, then the oldest keys
		for k := range t.failures {
			t.prune(k, now)
		}
		for k := range t.failures {
			if len(t.failures) < maxThrottleKeys {
				break
			}
			delete(t.failures, k)
		}
	}
	for _, k := range keys(user, ip) {
		t.failures[k] = append(t.failures[k], now)
	}
}

// Succeed clears the user's failures.
func (t *Throttle) Succeed(user string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.failures, "u:"+strings.ToLower(strings.TrimSpace(user)))
}

// Reset forgets every failure. For tests.
func (t *Throttle) Reset() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.failures = map[string][]time.Time{}
}
