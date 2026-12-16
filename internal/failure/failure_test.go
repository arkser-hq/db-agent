package failure

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
)

func TestLogUsesTypedCausesWithoutSensitiveText(t *testing.T) {
	tests := []struct {
		name   string
		cause  error
		reason string
		code   syscall.Errno
	}{
		{"locked state", &os.PathError{Op: "rename", Path: "sensitive-path", Err: syscall.EACCES}, "permission_denied", syscall.EACCES},
		{"dns", &url.Error{Op: "Put", URL: "https://example.invalid/?key=sensitive-token", Err: &net.DNSError{Name: "sensitive-host"}}, "dns", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			summary := errors.New("cannot access private state")
			err := At("replace", "run.json", WithCause(summary, tc.cause))
			if !errors.Is(err, summary) || !errors.Is(err, tc.cause) {
				t.Fatal("wrapped causes were lost")
			}
			var output bytes.Buffer
			Log(&output, "backup_retry", err)
			var entry struct {
				Operation string `json:"operation"`
				StateFile string `json:"state_file"`
				Reason    string `json:"reason"`
				Code      uint64 `json:"os_error_code"`
			}
			if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Operation != "replace" || entry.StateFile != "run.json" || entry.Reason != tc.reason || entry.Code != uint64(tc.code) {
				t.Fatalf("unexpected diagnostic fields: %+v", entry)
			}
			if strings.Contains(output.String(), "sensitive") {
				t.Fatal("diagnostics exposed the original error text")
			}
		})
	}
}
