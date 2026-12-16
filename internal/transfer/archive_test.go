package transfer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fivemanage/db-agent/internal/artifact"
	"github.com/fivemanage/db-agent/internal/controlplane"
	"github.com/fivemanage/db-agent/internal/failure"
	"github.com/fivemanage/db-agent/internal/key"
	"github.com/fivemanage/db-agent/internal/securefile"
)

type diagnosticEntry struct {
	Reason         string `json:"reason"`
	Operation      string `json:"operation"`
	HTTPStatus     int    `json:"http_status"`
	FailedPhase    string `json:"failed_phase"`
	TerminalReason string `json:"terminal_reason"`
	Disposition    string `json:"disposition"`
}

func decodeDiagnostic(t *testing.T, err error) diagnosticEntry {
	t.Helper()

	var output bytes.Buffer
	failure.Log(&output, "backup_retry", err)

	var entry diagnosticEntry
	if unmarshalErr := json.Unmarshal(output.Bytes(), &entry); unmarshalErr != nil {
		t.Fatalf("invalid diagnostic JSON %q: %v", output.String(), unmarshalErr)
	}
	return entry
}

func readArchivedAttempt(t *testing.T, dir, requestID string) archivedAttempt {
	t.Helper()

	data, err := securefile.Read(filepath.Join(dir, "archived", requestID, "attempt.json"), maxStateBytes)
	if err != nil {
		t.Fatalf("archived attempt.json missing or unsafe: %v", err)
	}

	var record archivedAttempt
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatalf("invalid archived attempt.json: %v", err)
	}
	return record
}

func TestTerminalInitiationInReadyPhaseArchivesCiphertextAndUnblocksFreshBackup(t *testing.T) {
	tests := []struct {
		name           string
		status         int
		terminalReason string
	}{
		{name: "gone", status: http.StatusGone, terminalReason: "attempt_expired"},
		{name: "conflict", status: http.StatusConflict, terminalReason: "attempt_conflict"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var puts atomic.Int32
			storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				puts.Add(1)
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer storage.Close()

			p := &fakePlane{
				url:           storage.URL,
				initiateError: &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable, Operation: "backup initiation"},
			}
			u := testUploader(t, p, storage, Options{})

			if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("first backup payload")), testKey(t), artifact.Zstd, nil); !errors.Is(err, ErrPending) {
				t.Fatalf("initial outage not queued: %v", err)
			}

			queued, err := u.load()
			if err != nil || queued == nil || queued.Phase != "ready" {
				t.Fatalf("expected queued ready entry, got %+v %v", queued, err)
			}
			oldRequestID := queued.RequestID

			p.initiateError = &controlplane.ResponseError{StatusCode: tc.status, Operation: "backup initiation"}
			err = u.Resume(context.Background())
			if !errors.Is(err, ErrArchived) || errors.Is(err, ErrPending) {
				t.Fatalf("expected ErrArchived without ErrPending, got: %v", err)
			}

			diag := decodeDiagnostic(t, err)
			if diag.FailedPhase != "initiate_backup" || diag.TerminalReason != tc.terminalReason ||
				diag.Disposition != "archived_with_ciphertext" || diag.HTTPStatus != tc.status {
				t.Fatalf("unexpected archive diagnostic: %+v", diag)
			}

			assertEmpty(t, u)

			record := readArchivedAttempt(t, u.dir, oldRequestID)
			if record.RequestID != oldRequestID || record.QueuePhase != "ready" ||
				record.FailedPhase != "initiate_backup" || record.TerminalReason != tc.terminalReason ||
				record.HTTPStatus != tc.status || record.Disposition != "archived_with_ciphertext" ||
				!record.HasCiphertext || record.ReconciliationRequired || record.Completion.Checksum == "" {
				t.Fatalf("unexpected archived record: %+v", record)
			}

			archivedCiphertext, err := os.ReadFile(filepath.Join(u.dir, "archived", oldRequestID, "ciphertext.bak"))
			if err != nil {
				t.Fatalf("archived ciphertext missing: %v", err)
			}
			var restored bytes.Buffer
			if _, err := artifact.Decrypt(context.Background(), &restored, bytes.NewReader(archivedCiphertext), testKey(t)); err != nil || restored.String() != "first backup payload" {
				t.Fatalf("archived ciphertext could not be decrypted: %v %q", err, restored.String())
			}

			p.initiateError = nil
			if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("fresh backup payload")), testKey(t), artifact.Zstd, nil); err != nil {
				t.Fatalf("fresh backup was not unblocked after archival: %v", err)
			}
			if puts.Load() != 1 || len(p.reports) != 1 || p.reports[0].Status != "success" {
				t.Fatalf("fresh backup did not complete cleanly: puts=%d reports=%+v", puts.Load(), p.reports)
			}
			if p.initiations[len(p.initiations)-1].RequestID == oldRequestID {
				t.Fatal("fresh backup reused archived request identity")
			}
			assertEmpty(t, u)
		})
	}
}

func TestTerminalReportDeliveryArchivesMetadataAndUnblocksFreshBackup(t *testing.T) {
	tests := []struct {
		name                   string
		setupFailed            bool
		failOnInitiate         bool
		status                 int
		failedPhase            string
		terminalReason         string
		disposition            string
		reconciliationRequired bool
	}{
		{
			name:           "failed report initiate 410",
			setupFailed:    true,
			failOnInitiate: true,
			status:         http.StatusGone,
			failedPhase:    "initiate_backup",
			terminalReason: "attempt_expired",
			disposition:    "archived_failed_report",
		},
		{
			name:           "failed report complete 410",
			setupFailed:    true,
			failOnInitiate: false,
			status:         http.StatusGone,
			failedPhase:    "complete_backup",
			terminalReason: "attempt_expired",
			disposition:    "archived_failed_report",
		},
		{
			name:                   "unconfirmed completion 410",
			status:                 http.StatusGone,
			failedPhase:            "complete_backup",
			terminalReason:         "attempt_expired",
			disposition:            "archived_unconfirmed_report",
			reconciliationRequired: true,
		},
		{
			name:                   "unconfirmed completion 409",
			status:                 http.StatusConflict,
			failedPhase:            "complete_backup",
			terminalReason:         "attempt_conflict",
			disposition:            "archived_unconfirmed_report",
			reconciliationRequired: true,
		},
		{
			name:                   "unconfirmed completion 422",
			status:                 http.StatusUnprocessableEntity,
			failedPhase:            "complete_backup",
			terminalReason:         "artifact_rejected",
			disposition:            "archived_unconfirmed_report",
			reconciliationRequired: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var puts atomic.Int32
			storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				puts.Add(1)
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer storage.Close()

			p := &fakePlane{url: storage.URL}
			u := testUploader(t, p, storage, Options{})

			if tc.setupFailed {
				if tc.failOnInitiate {
					p.initiateError = &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable}
				} else {
					p.completeError = &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable}
				}
				err := u.Run(context.Background(), io.NopCloser(strings.NewReader("payload")), key.Key{}, artifact.Zstd, nil)
				if !errors.Is(err, ErrPending) {
					t.Fatalf("failed report not queued: %v", err)
				}
			} else {
				p.completeError = &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable}
				err := u.Run(context.Background(), io.NopCloser(strings.NewReader("uploaded payload")), testKey(t), artifact.Zstd, nil)
				if !errors.Is(err, ErrPending) {
					t.Fatalf("unconfirmed completion not queued: %v", err)
				}
			}

			queued, err := u.load()
			if err != nil || queued == nil || queued.Phase != "report" {
				t.Fatalf("expected queued report entry, got %+v %v", queued, err)
			}
			oldRequestID := queued.RequestID
			oldChecksum := queued.Completion.Checksum

			if tc.failOnInitiate {
				p.initiateError = &controlplane.ResponseError{StatusCode: tc.status, Operation: "backup initiation"}
			} else {
				p.completeError = &controlplane.ResponseError{StatusCode: tc.status, Operation: "backup completion"}
			}

			err = u.Resume(context.Background())
			if !errors.Is(err, ErrArchived) || errors.Is(err, ErrPending) {
				t.Fatalf("expected ErrArchived without ErrPending, got: %v", err)
			}

			diag := decodeDiagnostic(t, err)
			if diag.FailedPhase != tc.failedPhase || diag.TerminalReason != tc.terminalReason ||
				diag.Disposition != tc.disposition || diag.HTTPStatus != tc.status {
				t.Fatalf("unexpected diagnostic: %+v", diag)
			}

			assertEmpty(t, u)

			record := readArchivedAttempt(t, u.dir, oldRequestID)
			if record.RequestID != oldRequestID || record.QueuePhase != "report" ||
				record.FailedPhase != tc.failedPhase || record.TerminalReason != tc.terminalReason ||
				record.HTTPStatus != tc.status || record.Disposition != tc.disposition ||
				record.HasCiphertext || record.ReconciliationRequired != tc.reconciliationRequired {
				t.Fatalf("unexpected archived attempt: %+v", record)
			}
			if tc.reconciliationRequired && (record.BackupID != "backup_1" || record.Completion.Status != "success" || record.Completion.Checksum != oldChecksum) {
				t.Fatalf("unconfirmed completion metadata lost: %+v", record)
			}
			if tc.setupFailed && (record.Completion.Status != "failed" || record.Problem != controlplane.BackupFailed) {
				t.Fatalf("failed report metadata lost: %+v", record)
			}

			p.initiateError = nil
			p.completeError = nil
			if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("fresh backup")), testKey(t), artifact.Zstd, nil); err != nil {
				t.Fatalf("fresh backup remained blocked after archival: %v", err)
			}
			assertEmpty(t, u)
		})
	}
}

func TestTemporaryAndNonTerminalResponsesRetainPendingAttempt(t *testing.T) {
	initiateCases := []struct {
		name string
		err  error
	}{
		{name: "network", err: &controlplane.TransportError{}},
		{name: "rate limit", err: &controlplane.ResponseError{StatusCode: http.StatusTooManyRequests}},
		{name: "503", err: &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable}},
		{name: "400", err: &controlplane.ResponseError{StatusCode: http.StatusBadRequest}},
		{name: "402 paused", err: &controlplane.ResponseError{StatusCode: http.StatusPaymentRequired}},
		{name: "404", err: &controlplane.ResponseError{StatusCode: http.StatusNotFound}},
		{name: "413", err: &controlplane.ResponseError{StatusCode: http.StatusRequestEntityTooLarge}},
		{name: "422 on initiate", err: &controlplane.ResponseError{StatusCode: http.StatusUnprocessableEntity}},
		{name: "credential rejected", err: controlplane.ErrCredentialRejected},
	}

	for _, tc := range initiateCases {
		t.Run("initiate/"+tc.name, func(t *testing.T) {
			storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer storage.Close()

			p := &fakePlane{url: storage.URL, initiateError: tc.err}
			u := testUploader(t, p, storage, Options{})

			err := u.Run(context.Background(), io.NopCloser(strings.NewReader("retained ciphertext")), testKey(t), artifact.Zstd, nil)
			if errors.Is(err, ErrArchived) {
				t.Fatalf("non-terminal error %s archived the queue: %v", tc.name, err)
			}

			queued, loadErr := u.load()
			if loadErr != nil || queued == nil || queued.Phase != "ready" {
				t.Fatalf("pending ready entry was not retained: %+v %v", queued, loadErr)
			}
			originalID := queued.RequestID

			if _, statErr := os.Stat(u.artifactPath()); statErr != nil {
				t.Fatalf("ciphertext was removed on non-terminal error: %v", statErr)
			}
			if _, statErr := os.Stat(u.archiveRoot()); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("archive directory created for non-terminal error: %v", statErr)
			}
			if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("duplicate")), testKey(t), artifact.Zstd, nil); !errors.Is(err, ErrBusy) {
				t.Fatalf("queue did not stay occupied: %v", err)
			}

			p.initiateError = nil
			if err := u.Resume(context.Background()); err != nil {
				t.Fatalf("retained attempt failed after recovery: %v", err)
			}
			if p.initiations[len(p.initiations)-1].RequestID != originalID {
				t.Fatal("retry changed request identity")
			}
			assertEmpty(t, u)
		})
	}

	completeCases := []struct {
		name string
		err  error
	}{
		{name: "network", err: &controlplane.TransportError{}},
		{name: "rate limit", err: &controlplane.ResponseError{StatusCode: http.StatusTooManyRequests}},
		{name: "503", err: &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable}},
		{name: "400", err: &controlplane.ResponseError{StatusCode: http.StatusBadRequest}},
		{name: "402 paused", err: &controlplane.ResponseError{StatusCode: http.StatusPaymentRequired}},
		{name: "404", err: &controlplane.ResponseError{StatusCode: http.StatusNotFound}},
		{name: "413", err: &controlplane.ResponseError{StatusCode: http.StatusRequestEntityTooLarge}},
		{name: "credential rejected", err: controlplane.ErrCredentialRejected},
	}

	for _, tc := range completeCases {
		t.Run("complete/"+tc.name, func(t *testing.T) {
			storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer storage.Close()

			p := &fakePlane{url: storage.URL, completeError: tc.err}
			u := testUploader(t, p, storage, Options{})

			err := u.Run(context.Background(), io.NopCloser(strings.NewReader("retained report")), testKey(t), artifact.Zstd, nil)
			if !errors.Is(err, ErrPending) || errors.Is(err, ErrArchived) {
				t.Fatalf("expected ErrPending without ErrArchived, got: %v", err)
			}

			queued, loadErr := u.load()
			if loadErr != nil || queued == nil || queued.Phase != "report" || queued.Completion.Status != "success" {
				t.Fatalf("pending report entry was not retained: %+v %v", queued, loadErr)
			}
			if _, statErr := os.Stat(u.archiveRoot()); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("archive directory created for non-terminal completion error: %v", statErr)
			}

			p.completeError = nil
			if err := u.Resume(context.Background()); err != nil {
				t.Fatalf("retained completion failed after recovery: %v", err)
			}
			assertEmpty(t, u)
		})
	}
}

func TestInterruptedArchivalPreservesReportAndCiphertextWithoutDuplicateWork(t *testing.T) {
	t.Run("interrupted before archive dir creation", func(t *testing.T) {
		storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer storage.Close()

		p := &fakePlane{
			url:           storage.URL,
			initiateError: &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable},
		}
		u := testUploader(t, p, storage, Options{})

		if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("interrupted archive 1")), testKey(t), artifact.Zstd, nil); !errors.Is(err, ErrPending) {
			t.Fatalf("initial run not queued: %v", err)
		}

		queued, err := u.load()
		if err != nil || queued == nil {
			t.Fatalf("missing queued state: %v", err)
		}
		oldRequestID := queued.RequestID

		// Block archive root creation with a regular file at "archived".
		blocker := u.archiveRoot()
		if err := os.WriteFile(blocker, []byte("block"), 0600); err != nil {
			t.Fatal(err)
		}

		p.initiateError = &controlplane.ResponseError{StatusCode: http.StatusGone, Operation: "backup initiation"}
		if err := u.Resume(context.Background()); !errors.Is(err, ErrLocal) {
			t.Fatalf("expected ErrLocal on blocked archive root, got: %v", err)
		}
		initiationsBeforeRecovery := len(p.initiations)

		// Active slot stays occupied and ciphertext stays intact until archival finishes.
		state, err := u.load()
		if err != nil || state == nil || state.Phase != "archiving" || state.Archive == nil {
			t.Fatalf("archiving intent was not persisted: %+v %v", state, err)
		}
		if _, err := os.Stat(u.artifactPath()); err != nil {
			t.Fatalf("ciphertext lost on interrupted archival: %v", err)
		}
		if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("duplicate")), testKey(t), artifact.Zstd, nil); !errors.Is(err, ErrBusy) {
			t.Fatalf("duplicate backup started during interrupted archival: %v", err)
		}

		if err := os.Remove(blocker); err != nil {
			t.Fatal(err)
		}

		restarted, err := New(u.dir, p, Options{})
		if err != nil {
			t.Fatal(err)
		}
		restarted.http.Transport = storage.Client().Transport

		err = restarted.Resume(context.Background())
		if !errors.Is(err, ErrArchived) {
			t.Fatalf("expected ErrArchived after recovery, got: %v", err)
		}
		if len(p.initiations) != initiationsBeforeRecovery || len(p.reports) != 0 {
			t.Fatalf("resuming interrupted archival made duplicate API calls: initiations=%d reports=%d", len(p.initiations), len(p.reports))
		}

		diag := decodeDiagnostic(t, err)
		if diag.FailedPhase != "initiate_backup" || diag.TerminalReason != "attempt_expired" ||
			diag.Disposition != "archived_with_ciphertext" || diag.HTTPStatus != http.StatusGone {
			t.Fatalf("unexpected diagnostic after recovery: %+v", diag)
		}

		record := readArchivedAttempt(t, u.dir, oldRequestID)
		if record.RequestID != oldRequestID || !record.HasCiphertext {
			t.Fatalf("unexpected recovered archive record: %+v", record)
		}
		archivedBytes, err := os.ReadFile(filepath.Join(u.dir, "archived", oldRequestID, "ciphertext.bak"))
		if err != nil {
			t.Fatalf("archived ciphertext missing after recovery: %v", err)
		}
		var restored bytes.Buffer
		if _, err := artifact.Decrypt(context.Background(), &restored, bytes.NewReader(archivedBytes), testKey(t)); err != nil || restored.String() != "interrupted archive 1" {
			t.Fatalf("archived ciphertext corrupted after recovery: %v", err)
		}
		assertEmpty(t, restarted)

		p.initiateError = nil
		if err := restarted.Run(context.Background(), io.NopCloser(strings.NewReader("fresh after recovery")), testKey(t), artifact.Zstd, nil); err != nil {
			t.Fatalf("fresh backup failed after archival recovery: %v", err)
		}
		assertEmpty(t, restarted)
	})

	t.Run("interrupted after moving ciphertext before writing report", func(t *testing.T) {
		storage := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusNoContent)
		}))
		defer storage.Close()

		p := &fakePlane{
			url:           storage.URL,
			initiateError: &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable},
		}
		u := testUploader(t, p, storage, Options{})

		if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("interrupted archive 2")), testKey(t), artifact.Zstd, nil); !errors.Is(err, ErrPending) {
			t.Fatalf("initial run not queued: %v", err)
		}

		queued, err := u.load()
		if err != nil || queued == nil {
			t.Fatalf("missing queued state: %v", err)
		}
		oldRequestID := queued.RequestID

		// Pre-create private archive dirs and block attempt.json.next with a non-empty dir
		// so ciphertext moves into archive first and writing attempt.json fails.
		if err := securefile.EnsurePrivateDir(u.archiveRoot()); err != nil {
			t.Fatal(err)
		}
		attemptDir := u.archiveDir(oldRequestID)
		if err := securefile.EnsurePrivateDir(attemptDir); err != nil {
			t.Fatal(err)
		}
		stagedBlock := filepath.Join(attemptDir, "attempt.json.next")
		if err := os.Mkdir(stagedBlock, 0700); err != nil {
			t.Fatal(err)
		}
		blockFile := filepath.Join(stagedBlock, "keep")
		if err := os.WriteFile(blockFile, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}

		p.initiateError = &controlplane.ResponseError{StatusCode: http.StatusGone, Operation: "backup initiation"}
		if err := u.Resume(context.Background()); !errors.Is(err, ErrLocal) {
			t.Fatalf("expected ErrLocal when report staging fails, got: %v", err)
		}
		initiationsBeforeRecovery := len(p.initiations)

		if _, err := os.Stat(filepath.Join(attemptDir, "ciphertext.bak")); err != nil {
			t.Fatalf("ciphertext was not preserved in archive before interruption: %v", err)
		}
		if _, err := os.Stat(u.statePath()); err != nil {
			t.Fatalf("pending.json was released before attempt.json succeeded: %v", err)
		}
		if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("duplicate")), testKey(t), artifact.Zstd, nil); !errors.Is(err, ErrBusy) {
			t.Fatalf("duplicate backup started before archival finished: %v", err)
		}

		if err := os.Remove(blockFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(stagedBlock); err != nil {
			t.Fatal(err)
		}

		restarted, err := New(u.dir, p, Options{})
		if err != nil {
			t.Fatal(err)
		}
		restarted.http.Transport = storage.Client().Transport

		if err := restarted.Resume(context.Background()); !errors.Is(err, ErrArchived) {
			t.Fatalf("expected ErrArchived after report retry, got: %v", err)
		}
		if len(p.initiations) != initiationsBeforeRecovery || len(p.reports) != 0 {
			t.Fatalf("resuming after ciphertext move made duplicate API calls: initiations=%d reports=%d", len(p.initiations), len(p.reports))
		}

		record := readArchivedAttempt(t, u.dir, oldRequestID)
		if record.RequestID != oldRequestID || !record.HasCiphertext || record.Disposition != "archived_with_ciphertext" {
			t.Fatalf("unexpected recovered report: %+v", record)
		}
		archivedBytes, err := os.ReadFile(filepath.Join(attemptDir, "ciphertext.bak"))
		if err != nil {
			t.Fatalf("archived ciphertext missing: %v", err)
		}
		var restored bytes.Buffer
		if _, err := artifact.Decrypt(context.Background(), &restored, bytes.NewReader(archivedBytes), testKey(t)); err != nil || restored.String() != "interrupted archive 2" {
			t.Fatalf("archived ciphertext could not be decrypted: %v", err)
		}
		assertEmpty(t, restarted)

		p.initiateError = nil
		if err := restarted.Run(context.Background(), io.NopCloser(strings.NewReader("fresh backup")), testKey(t), artifact.Zstd, nil); err != nil {
			t.Fatalf("fresh backup failed after recovery: %v", err)
		}
		assertEmpty(t, restarted)
	})

	if runtime.GOOS != "windows" {
		t.Run("interrupted on unix between link and unlink", func(t *testing.T) {
			p := &fakePlane{
				url:           "https://storage.example/backup",
				initiateError: &controlplane.ResponseError{StatusCode: http.StatusServiceUnavailable},
			}
			u := testUploader(t, p, nil, Options{})

			if err := u.Run(context.Background(), io.NopCloser(strings.NewReader("unix link crash")), testKey(t), artifact.Zstd, nil); !errors.Is(err, ErrPending) {
				t.Fatalf("initial run not queued: %v", err)
			}

			e, err := u.load()
			if err != nil || e == nil {
				t.Fatalf("missing queued entry: %v", err)
			}
			e.Phase = "archiving"
			e.Archive = &archiveState{
				QueuePhase:     "ready",
				FailedPhase:    "initiate_backup",
				TerminalReason: "attempt_expired",
				HTTPStatus:     http.StatusGone,
				Disposition:    "archived_with_ciphertext",
				ArchivedAt:     time.Now().UTC(),
				HasCiphertext:  true,
			}
			if err := u.save(e); err != nil {
				t.Fatal(err)
			}
			if err := securefile.EnsurePrivateDir(u.archiveRoot()); err != nil {
				t.Fatal(err)
			}
			attemptDir := u.archiveDir(e.RequestID)
			if err := securefile.EnsurePrivateDir(attemptDir); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(u.artifactPath(), filepath.Join(attemptDir, "ciphertext.bak")); err != nil {
				t.Fatal(err)
			}

			initiationsBefore := len(p.initiations)
			if err := u.Resume(context.Background()); !errors.Is(err, ErrArchived) {
				t.Fatalf("expected ErrArchived after link-crash recovery, got: %v", err)
			}
			if len(p.initiations) != initiationsBefore {
				t.Fatal("link-crash recovery made duplicate API calls")
			}
			assertEmpty(t, u)

			archivedBytes, err := os.ReadFile(filepath.Join(attemptDir, "ciphertext.bak"))
			if err != nil {
				t.Fatalf("archived ciphertext missing: %v", err)
			}
			var restored bytes.Buffer
			if _, err := artifact.Decrypt(context.Background(), &restored, bytes.NewReader(archivedBytes), testKey(t)); err != nil || restored.String() != "unix link crash" {
				t.Fatalf("archived ciphertext could not be decrypted: %v", err)
			}
		})
	}
}
