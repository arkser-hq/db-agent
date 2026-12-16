package transfer

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/fivemanage/db-agent/internal/controlplane"
	"github.com/fivemanage/db-agent/internal/failure"
	"github.com/fivemanage/db-agent/internal/securefile"
)

type archivedAttempt struct {
	Version                int                                `json:"version"`
	RequestID              string                             `json:"request_id"`
	BackupID               string                             `json:"backup_id,omitempty"`
	QueuePhase             string                             `json:"queue_phase"`
	FailedPhase            string                             `json:"failed_phase"`
	TerminalReason         string                             `json:"terminal_reason"`
	HTTPStatus             int                                `json:"http_status"`
	Disposition            string                             `json:"disposition"`
	HasCiphertext          bool                               `json:"has_ciphertext"`
	ReconciliationRequired bool                               `json:"reconciliation_required"`
	ArchivedAt             time.Time                          `json:"archived_at"`
	Sessions               int                                `json:"sessions"`
	Initiation             controlplane.InitiateBackupRequest `json:"initiation"`
	Completion             controlplane.CompleteBackupRequest `json:"completion"`
	Problem                controlplane.Problem               `json:"problem,omitempty"`
}

// terminalAPIError matches only documented, attempt-specific rejections that
// cannot succeed on retry with the same immutable identity and metadata.
func terminalAPIError(phase string, err error) (string, int, bool) {
	if errors.Is(err, controlplane.ErrCredentialRejected) {
		return "", 0, false
	}

	var response *controlplane.ResponseError
	if !errors.As(err, &response) {
		return "", 0, false
	}

	switch response.StatusCode {
	case http.StatusGone:
		return "attempt_expired", response.StatusCode, true
	case http.StatusConflict:
		return "attempt_conflict", response.StatusCode, true
	case http.StatusUnprocessableEntity:
		if phase == "complete_backup" {
			return "artifact_rejected", response.StatusCode, true
		}
	}

	return "", 0, false
}

func archiveOperationName(phase string) string {
	if phase == "complete_backup" {
		return "backup completion"
	}
	return "backup initiation"
}

func (u *Uploader) archiveRoot() string {
	return filepath.Join(u.dir, "archived")
}

func (u *Uploader) archiveDir(requestID string) string {
	return filepath.Join(u.archiveRoot(), requestID)
}

func (u *session) archive(e *entry, failedPhase, terminalReason string, httpStatus int, cause error) error {
	queuePhase := e.Phase
	hasCiphertext := false
	reconciliationRequired := false
	disposition := "archived_failed_report"

	switch queuePhase {
	case "ready":
		_, err := os.Lstat(u.artifactPath())
		if err == nil {
			hasCiphertext = true
			disposition = "archived_with_ciphertext"
		} else if errors.Is(err, os.ErrNotExist) {
			disposition = "archived_metadata_only"
		} else {
			return &safeError{ErrLocal, failure.At("stat", "ciphertext.bak", err)}
		}
	case "report":
		if e.Completion.Status == "success" {
			reconciliationRequired = true
			disposition = "archived_unconfirmed_report"
		}
	default:
		return ErrLocal
	}

	e.Phase = "archiving"
	e.Archive = &archiveState{
		QueuePhase:             queuePhase,
		FailedPhase:            failedPhase,
		TerminalReason:         terminalReason,
		HTTPStatus:             httpStatus,
		Disposition:            disposition,
		ArchivedAt:             time.Now().UTC(),
		HasCiphertext:          hasCiphertext,
		ReconciliationRequired: reconciliationRequired,
	}

	// Commit archival intent before moving ciphertext or releasing pending.json
	// so any interruption resumes archival without duplicate API calls or runs.
	if err := u.save(e); err != nil {
		return err
	}

	return u.finishArchive(e, cause)
}

func (u *session) finishArchive(e *entry, cause error) error {
	if e.Archive == nil {
		return ErrLocal
	}

	if err := securefile.EnsurePrivateDir(u.archiveRoot()); err != nil {
		return &safeError{ErrLocal, failure.At("create_archive_dir", "archived", err)}
	}

	attemptDir := u.archiveDir(e.RequestID)
	if err := securefile.EnsurePrivateDir(attemptDir); err != nil {
		return &safeError{ErrLocal, failure.At("create_archive_dir", "archived", err)}
	}

	if e.Archive.HasCiphertext {
		if err := u.archiveCiphertext(filepath.Join(attemptDir, "ciphertext.bak")); err != nil {
			return err
		}
	}

	if err := u.writeArchivedAttempt(attemptDir, e); err != nil {
		return err
	}

	if err := u.notify(e, true); err != nil {
		return err
	}

	if err := remove(u.statePath()); err != nil {
		return failure.At("remove", "pending.json", err)
	}

	if cause == nil {
		cause = failure.At(e.Archive.FailedPhase, "", &controlplane.ResponseError{
			StatusCode: e.Archive.HTTPStatus,
			Operation:  archiveOperationName(e.Archive.FailedPhase),
		})
	}

	return failure.Archived(
		e.Archive.FailedPhase,
		e.Archive.TerminalReason,
		e.Archive.Disposition,
		&safeError{ErrArchived, cause},
	)
}

func (u *Uploader) archiveCiphertext(dst string) error {
	src := u.artifactPath()
	srcInfo, srcErr := os.Lstat(src)
	if srcErr != nil && !errors.Is(srcErr, os.ErrNotExist) {
		return &safeError{ErrLocal, failure.At("stat", "ciphertext.bak", srcErr)}
	}
	dstInfo, dstErr := os.Lstat(dst)
	if dstErr != nil && !errors.Is(dstErr, os.ErrNotExist) {
		return &safeError{ErrLocal, failure.At("stat", "ciphertext.bak", dstErr)}
	}

	if dstErr == nil {
		file, err := securefile.Open(dst, u.options.MaxBytes)
		if err != nil {
			return &safeError{ErrLocal, failure.At("validate", "ciphertext.bak", err)}
		}
		file.Close()

		if srcErr == nil {
			if !os.SameFile(srcInfo, dstInfo) {
				return failure.At("archive", "ciphertext.bak", failure.Because("ciphertext_conflict", ErrLocal))
			}
			if err := remove(src); err != nil {
				return failure.At("remove", "ciphertext.bak", err)
			}
		}

		return nil
	}

	if srcErr != nil {
		return &safeError{ErrLocal, failure.At("open", "ciphertext.bak", srcErr)}
	}

	file, err := securefile.Open(src, u.options.MaxBytes)
	if err != nil {
		return &safeError{ErrLocal, failure.At("open", "ciphertext.bak", err)}
	}
	file.Close()

	if err := securefile.Publish(src, dst); err != nil {
		return &safeError{ErrLocal, failure.At("archive", "ciphertext.bak", err)}
	}
	if err := remove(src); err != nil {
		return failure.At("remove", "ciphertext.bak", err)
	}

	return nil
}

func (u *Uploader) writeArchivedAttempt(dir string, e *entry) error {
	record := archivedAttempt{
		Version:                1,
		RequestID:              e.RequestID,
		BackupID:               e.BackupID,
		QueuePhase:             e.Archive.QueuePhase,
		FailedPhase:            e.Archive.FailedPhase,
		TerminalReason:         e.Archive.TerminalReason,
		HTTPStatus:             e.Archive.HTTPStatus,
		Disposition:            e.Archive.Disposition,
		HasCiphertext:          e.Archive.HasCiphertext,
		ReconciliationRequired: e.Archive.ReconciliationRequired,
		ArchivedAt:             e.Archive.ArchivedAt,
		Sessions:               e.Sessions,
		Initiation:             e.Initiation,
		Completion:             e.Completion,
		Problem:                e.Completion.Problem,
	}

	data, err := json.Marshal(record)
	if err != nil || len(data) > maxStateBytes {
		return ErrLocal
	}

	reportPath := filepath.Join(dir, "attempt.json")
	staged := reportPath + ".next"
	if err := remove(staged); err != nil {
		return failure.At("remove_staging_file", "attempt.json", err)
	}
	if err := securefile.Create(staged, data); err != nil {
		return &safeError{ErrLocal, failure.At("write_staging_file", "attempt.json", err)}
	}
	defer remove(staged)
	if err := securefile.ReplaceDurable(staged, reportPath); err != nil {
		return &safeError{ErrLocal, failure.At("replace", "attempt.json", err)}
	}

	return nil
}
