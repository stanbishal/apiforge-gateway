// Package redact removes credentials from text before it reaches logs.
package redact

import (
	"io"
	"regexp"
	"strings"
)

var (
	// key=value / key: value pairs in query strings, headers and JSON.
	pairPattern = regexp.MustCompile(`(?i)("?(?:x-api-key|api[_-]?key|authorization|access[_-]?token|token|secret|password)"?\s*[=:]\s*"?)([^"&\s,}]+)`)
	// APIForge keys: keep the public prefix so operators can still identify the key.
	apiKeyPattern = regexp.MustCompile(`(af_live_[A-Za-z0-9]+_)[A-Za-z0-9_-]+`)
	// Authorization header values (Bearer, Basic, ...).
	schemePattern = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+`)
	// Provider-style secret keys such as sk-... and sk_live_...
	providerKeyPattern = regexp.MustCompile(`\bsk[-_][A-Za-z0-9_-]{8,}`)
)

// String returns s with every known credential shape replaced.
func String(s string) string {
	s = pairPattern.ReplaceAllStringFunc(s, func(match string) string {
		parts := pairPattern.FindStringSubmatch(match)
		if apiKeyPattern.MatchString(parts[2]) || strings.EqualFold(parts[2], "bearer") ||
			strings.EqualFold(parts[2], "basic") {
			return match // handled below, keeping the key prefix / auth scheme visible
		}
		return parts[1] + "[REDACTED]"
	})
	s = apiKeyPattern.ReplaceAllString(s, "${1}[REDACTED]")
	s = schemePattern.ReplaceAllString(s, "${1} [REDACTED]")
	return providerKeyPattern.ReplaceAllString(s, "[REDACTED]")
}

type writer struct{ w io.Writer }

// NewWriter wraps w so everything written through it is redacted first.
// The standard logger writes one line per Write call, so patterns never span calls.
func NewWriter(w io.Writer) io.Writer { return writer{w} }

func (r writer) Write(p []byte) (int, error) {
	if _, err := io.WriteString(r.w, String(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}
