package agent

import "regexp"

type rule struct {
	kind string
	re   *regexp.Regexp
	repl string
}

// Secrets are removed on the node, before a line leaves it. Specific shapes come first so the generic
// key=value rule cannot hide which kind of secret it was. The same families are removed again by the
// core service before any text reaches a model.
var rules = []rule{
	{"private-key", regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "[REDACTED:private-key]"},
	{"private-key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[A-Za-z0-9+/=\s]{20,}`), "[REDACTED:private-key]"},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), "[REDACTED:jwt]"},
	{"aws-key", regexp.MustCompile(`\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[A-Z0-9]{16}\b`), "[REDACTED:aws-key]"},
	{"github-token", regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b`), "[REDACTED:github-token]"},
	{"slack-token", regexp.MustCompile(`\bxox[abprs]-[A-Za-z0-9-]{10,}\b`), "[REDACTED:slack-token]"},
	{"kubesearch-token", regexp.MustCompile(`\bksat_[0-9a-f]{16}\.[A-Za-z0-9_-]{20,}\b`), "[REDACTED:kubesearch-token]"},
	{"bearer", regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}`), "Bearer [REDACTED:bearer]"},
	{"basic-auth", regexp.MustCompile(`(?i)\b(authorization\s*[:=]\s*)basic\s+[A-Za-z0-9+/=]{8,}`), "${1}Basic [REDACTED:basic-auth]"},
	{"url-credentials", regexp.MustCompile(`\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@`), "${1}[REDACTED:url-credentials]@"},
	{"secret-assignment", regexp.MustCompile(`(?i)\b([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|private[_-]?key|credential)[A-Za-z0-9_.-]*)("?\s*[:=]\s*"?)[^\s"',;&]{3,}`), "${1}${2}[REDACTED:secret-assignment]"},
	{"email", regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b`), "[REDACTED:email]"},
}

// Redact returns line with secrets replaced, and how many replacements were made.
func Redact(line string) (string, int) {
	n := 0
	for _, r := range rules {
		n += len(r.re.FindAllStringIndex(line, -1))
		line = r.re.ReplaceAllString(line, r.repl)
	}
	return line, n
}
