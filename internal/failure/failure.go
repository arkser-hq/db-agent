// Package failure describes errors without printing paths, URLs or raw messages.
package failure

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"
)

type operationError struct {
	error
	operation string
	file      string
}

func (e *operationError) Unwrap() error { return e.error }

// At attaches constant diagnostic labels. file must be a fixed name, never a path.
func At(operation, file string, err error) error {
	return &operationError{err, operation, file}
}

type classifiedError struct {
	summary error
	cause   error
}

func (e *classifiedError) Error() string   { return e.summary.Error() }
func (e *classifiedError) Unwrap() []error { return []error{e.summary, e.cause} }

// WithCause keeps the public error unchanged while exposing its typed cause.
func WithCause(summary, cause error) error {
	return &classifiedError{summary, cause}
}

type reasonError struct {
	error
	reason string
}

func (e *reasonError) Unwrap() error         { return e.error }
func (e *reasonError) FailureReason() string { return e.reason }

// Because associates a stable diagnostic reason without changing the message.
func Because(reason string, err error) error {
	return &reasonError{err, reason}
}

type queuedError struct {
	error
	age      time.Duration
	sessions int
}

func (e *queuedError) Unwrap() error { return e.error }

// Queued describes the age of the durable work and its recorded upload sessions.
func Queued(age time.Duration, sessions int, err error) error {
	return &queuedError{err, age, sessions}
}

type archivedError struct {
	error
	phase       string
	reason      string
	disposition string
}

func (e *archivedError) Unwrap() error { return e.error }

// Archived attaches constant diagnostic labels describing a terminal queued
// attempt that was moved out of the active slot.
func Archived(phase, terminalReason, disposition string, err error) error {
	return &archivedError{err, phase, terminalReason, disposition}
}

// Details projects only allowlisted fields, including when err wraps a secret.
func Details(err error) []slog.Attr {
	attrs := []slog.Attr{slog.String("os", runtime.GOOS), slog.String("reason", reason(err))}
	var operation *operationError
	if errors.As(err, &operation) {
		attrs = append(attrs, slog.String("operation", operation.operation))
		if operation.file != "" {
			attrs = append(attrs, slog.String("state_file", operation.file))
		}
	}
	var status interface{ HTTPStatus() int }
	if errors.As(err, &status) {
		attrs = append(attrs, slog.Int("http_status", status.HTTPStatus()))
	}
	var process interface{ ExitCode() int }
	if errors.As(err, &process) {
		attrs = append(attrs, slog.Int("process_exit_code", process.ExitCode()))
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		attrs = append(attrs, slog.Uint64("os_error_code", uint64(errno)))
	}
	var queued *queuedError
	if errors.As(err, &queued) {
		attrs = append(attrs, slog.Int64("queue_age_seconds", int64(queued.age/time.Second)), slog.Int("upload_sessions", queued.sessions))
	}
	var archived *archivedError
	if errors.As(err, &archived) {
		if archived.phase != "" {
			attrs = append(attrs, slog.String("failed_phase", archived.phase))
		}
		if archived.reason != "" {
			attrs = append(attrs, slog.String("terminal_reason", archived.reason))
		}
		if archived.disposition != "" {
			attrs = append(attrs, slog.String("disposition", archived.disposition))
		}
	}
	return attrs
}

func Log(output io.Writer, stage string, err error) {
	attrs := append([]slog.Attr{slog.String("stage", stage)}, Details(err)...)
	slog.New(slog.NewJSONHandler(output, nil)).LogAttrs(context.Background(), slog.LevelError, "db-agent operation failed", attrs...)
}

func reason(err error) string {
	var dns *net.DNSError
	var timeout net.Error
	var certificate *tls.CertificateVerificationError
	var invalidCertificate x509.CertificateInvalidError
	var authority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var status interface{ HTTPStatus() int }
	var process interface{ ExitCode() int }
	var rejected interface{ FailureReason() string }
	var errno syscall.Errno
	switch {
	case errors.As(err, &dns):
		return "dns"
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "timeout"
	case errors.As(err, &certificate), errors.As(err, &invalidCertificate), errors.As(err, &authority), errors.As(err, &hostname):
		return "tls_certificate"
	case errors.Is(err, syscall.ECONNREFUSED), runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10061)):
		return "connection_refused"
	case errors.Is(err, syscall.ENOSPC), runtime.GOOS == "windows" && (errors.Is(err, syscall.Errno(112)) || errors.Is(err, syscall.Errno(39))):
		return "disk_full"
	case errors.Is(err, os.ErrPermission):
		return "permission_denied"
	case runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(32)):
		return "sharing_violation"
	case errors.As(err, &status):
		return "http_error"
	case errors.As(err, &process):
		return "process_exit"
	case errors.As(err, &rejected):
		return rejected.FailureReason()
	case errors.As(err, &errno):
		return "os_error"
	case errors.Is(err, context.Canceled):
		return "canceled"
	default:
		return "operation_failed"
	}
}
