package redact

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestSecretsNeverReachLogs(t *testing.T) {
	secrets := []string{
		"af_live_abc123_S3cretPart-xyz_987",
		"Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		"sk-proj-abcdefghijklmnop",
		"sk_live_1234567890abcdef",
	}
	lines := []string{
		"upstream proxy error: Get \"https://u.test/x?api_key=hunter2&ok=1\": dial tcp: refused",
		`header X-API-Key: af_live_abc123_S3cretPart-xyz_987`,
		"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
		`{"password":"pa55word","token":"tok-123","model":"gpt"}`,
		"provider key sk-proj-abcdefghijklmnop rejected; billing sk_live_1234567890abcdef",
	}

	var out bytes.Buffer
	logger := log.New(NewWriter(&out), "", 0)
	for _, line := range lines {
		logger.Println(line)
	}
	got := out.String()

	for _, secret := range append(secrets, "hunter2", "pa55word", "tok-123", "S3cretPart", "eyJhbGciOiJIUzI1NiJ9") {
		if strings.Contains(got, secret) {
			t.Errorf("secret %q leaked into log output:\n%s", secret, got)
		}
	}
	for _, kept := range []string{"af_live_abc123_", "Bearer [REDACTED]", "ok=1", `"model":"gpt"`, "dial tcp: refused"} {
		if !strings.Contains(got, kept) {
			t.Errorf("expected non-secret %q to survive redaction:\n%s", kept, got)
		}
	}
}
