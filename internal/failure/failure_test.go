package failure

import (
	"bytes"
	"context"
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

func TestLogPreservesExplicitReasonAndConcreteCauseOverCancellation(t *testing.T) {
	tests := []struct {
		name   string
		err    error
		reason string
		code   syscall.Errno
	}{
		{
			name:   "explicit reason with errno",
			err:    WithCause(Because("unsafe_acl", errors.New("unsafe")), syscall.Errno(4312)),
			reason: "unsafe_acl",
			code:   syscall.Errno(4312),
		},
		{
			name:   "joined concrete cause with canceled child",
			err:    errors.Join(&os.PathError{Op: "write", Path: "sensitive", Err: syscall.ENOSPC}, context.Canceled),
			reason: "disk_full",
			code:   syscall.ENOSPC,
		},
		{
			name:   "pure cancellation",
			err:    context.Canceled,
			reason: "canceled",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var output bytes.Buffer
			Log(&output, "backup", tc.err)

			var entry struct {
				Reason string `json:"reason"`
				Code   uint64 `json:"os_error_code"`
			}
			if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
				t.Fatal(err)
			}
			if entry.Reason != tc.reason || entry.Code != uint64(tc.code) {
				t.Fatalf("unexpected diagnostic fields: %+v", entry)
			}
		})
	}
}

func TestLogIncludesArchivedAttemptDiagnosticsWithoutSensitiveText(t *testing.T) {
	cause := At("complete_backup", "", WithCause(errors.New("backup rejected"), &httpStatusError{code: 410}))
	err := Archived("complete_backup", "attempt_expired", "archived_unconfirmed_report", cause)

	var output bytes.Buffer
	Log(&output, "backup_retry", err)

	var entry struct {
		Stage          string `json:"stage"`
		Reason         string `json:"reason"`
		Operation      string `json:"operation"`
		HTTPStatus     int    `json:"http_status"`
		FailedPhase    string `json:"failed_phase"`
		TerminalReason string `json:"terminal_reason"`
		Disposition    string `json:"disposition"`
	}
	if err := json.Unmarshal(output.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.Stage != "backup_retry" || entry.Reason != "http_error" || entry.Operation != "complete_backup" ||
		entry.HTTPStatus != 410 || entry.FailedPhase != "complete_backup" ||
		entry.TerminalReason != "attempt_expired" || entry.Disposition != "archived_unconfirmed_report" {
		t.Fatalf("unexpected archived diagnostic fields: %+v", entry)
	}
}

type httpStatusError struct {
	code int
}

func (e *httpStatusError) Error() string   { return "secret-response-body" }
func (e *httpStatusError) HTTPStatus() int { return e.code }
