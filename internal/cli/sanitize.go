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
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sanitize makes text that came from the server safe to print on a terminal.
//
// Log lines, scanner output and model text are written by other people and programs. An escape sequence
// in a log line can rewrite the analyst's screen, set the window title, or hide text; a bidirectional
// control can reorder it. Every string from the server goes through here before it is printed.
// Tabs and newlines are kept; everything else that is a control or format character is dropped, and
// ANSI CSI and OSC sequences are removed whole so their payload does not print as text.
func Sanitize(s string) string {
	if s == "" {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		c := s[i]
		if c == 0x1b { // ESC: drop the whole sequence
			i = skipEscape(s, i)
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		if r == utf8.RuneError && size == 1 {
			continue // invalid UTF-8
		}
		switch {
		case r == '\t' || r == '\n':
			b.WriteRune(r)
		case r == '\r':
			// A bare carriage return lets later text overwrite earlier text on the same line.
			continue
		case unicode.IsControl(r), isBidiOrInvisible(r):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isBidiOrInvisible(r rune) bool {
	switch {
	case r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069, r == 0x200e, r == 0x200f:
		return true
	case r >= 0x200b && r <= 0x200d, r == 0x2060, r == 0xfeff:
		return true
	}
	return false
}

// skipEscape returns the index after the escape sequence starting at s[i] (which is ESC).
func skipEscape(s string, i int) int {
	i++ // past ESC
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[': // CSI: parameters, intermediates, then a final byte 0x40-0x7e
		i++
		for i < len(s) && s[i] >= 0x20 && s[i] <= 0x3f {
			i++
		}
		if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
			i++
		}
	case ']', 'P', 'X', '^', '_': // OSC, DCS, SOS, PM, APC: end at BEL or ST (ESC \)
		i++
		for i < len(s) {
			if s[i] == 0x07 {
				return i + 1
			}
			if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
				return i + 2
			}
			i++
		}
	default: // a two-byte escape such as ESC c
		i++
	}
	return i
}

// Truncate shortens s to n runes (after sanitizing), marking the cut.
func Truncate(s string, n int) string {
	s = strings.ReplaceAll(Sanitize(s), "\n", " ")
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}
