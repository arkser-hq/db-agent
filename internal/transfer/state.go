package transfer

import (
	"encoding/json"
	"errors"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/fivemanage/db-agent/internal/controlplane"
	"github.com/fivemanage/db-agent/internal/failure"
	"github.com/fivemanage/db-agent/internal/securefile"
)

var identityPattern = regexp.MustCompile(`^[a-f0-9]{64}$`)
var backupPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var checksumPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

const maxStateBytes = 72 << 10

type archiveState struct {
	QueuePhase             string    `json:"queue_phase"`
	FailedPhase            string    `json:"failed_phase"`
	TerminalReason         string    `json:"terminal_reason"`
	HTTPStatus             int       `json:"http_status"`
	Disposition            string    `json:"disposition"`
	ArchivedAt             time.Time `json:"archived_at"`
	HasCiphertext          bool      `json:"has_ciphertext"`
	ReconciliationRequired bool      `json:"reconciliation_required"`
}

type entry struct {
	Version    int                                `json:"version"`
	Initiation controlplane.InitiateBackupRequest `json:"initiation"`
	RequestID  string                             `json:"request_id"`
	BackupID   string                             `json:"backup_id,omitempty"`
	Phase      string                             `json:"phase"`
	Sessions   int                                `json:"sessions"`
	NotBefore  time.Time                          `json:"not_before,omitempty"`
	Completion controlplane.CompleteBackupRequest `json:"completion"`
	Problem    controlplane.Problem               `json:"problem,omitempty"`
	Archive    *archiveState                      `json:"archive,omitempty"`
}

func (u *Uploader) statePath() string {
	return filepath.Join(u.dir, "pending.json")
}

func (u *Uploader) artifactPath() string {
	return filepath.Join(u.dir, "ciphertext.bak")
}

func (u *Uploader) load() (*entry, error) {
	data, err := securefile.Read(u.statePath(), maxStateBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &safeError{ErrLocal, failure.At("read", "pending.json", err)}
	}

	var e entry
	if json.Unmarshal(data, &e) != nil || !e.valid() {
		return nil, failure.At("validate", "pending.json", failure.Because("invalid_state", ErrLocal))
	}

	e.Initiation.RequestID = e.RequestID
	e.Completion.Problem = e.Problem

	return &e, nil
}

func (e *entry) valid() bool {
	if e.Version != 1 || !identityPattern.MatchString(e.RequestID) {
		return false
	}
	if e.BackupID != "" && !backupPattern.MatchString(e.BackupID) {
		return false
	}

	initiation := e.Initiation
	if initiation.StartedAt.IsZero() || initiation.StartedAt.After(time.Now().Add(time.Minute)) {
		return false
	}
	if initiation.EstimatedSizeBytes != nil && *initiation.EstimatedSizeBytes < 0 {
		return false
	}
	if initiation.UploadMode != "" && initiation.UploadMode != "single" && initiation.UploadMode != "multipart" {
		return false
	}
	if initiation.PartSizeBytes < 0 || (initiation.PartSizeBytes > 0 && initiation.UploadMode != "multipart") {
		return false
	}

	if e.Phase != "building" && e.Phase != "ready" && e.Phase != "report" && e.Phase != "archiving" {
		return false
	}
	if e.Sessions < 0 || e.Sessions > 3 {
		return false
	}

	completion := e.Completion
	if completion.SizeBytes < 0 || completion.DurationSeconds < 0 ||
		math.IsNaN(completion.DurationSeconds) || math.IsInf(completion.DurationSeconds, 0) {
		return false
	}

	switch completion.Status {
	case "success":
		if !checksumPattern.MatchString(completion.Checksum) || e.Problem != controlplane.NoProblem {
			return false
		}
		if len(completion.Parts) > 0 && !controlplane.ValidCompletedParts(completion.Parts) {
			return false
		}
	case "failed":
		if completion.Checksum != "" || len(completion.Parts) > 0 ||
			(e.Problem != controlplane.BackupFailed && e.Problem != controlplane.UploadFailed) {
			return false
		}
	default:
		return false
	}

	if e.Phase == "archiving" {
		return e.Archive != nil && e.Archive.valid(completion.Status)
	}
	if e.Archive != nil {
		return false
	}

	return e.Phase != "ready" || completion.Status == "success"
}

func (a *archiveState) valid(completionStatus string) bool {
	if a.ArchivedAt.IsZero() || a.ArchivedAt.After(time.Now().Add(time.Minute)) {
		return false
	}

	switch a.FailedPhase {
	case "initiate_backup":
		if !((a.HTTPStatus == 410 && a.TerminalReason == "attempt_expired") ||
			(a.HTTPStatus == 409 && a.TerminalReason == "attempt_conflict")) {
			return false
		}
	case "complete_backup":
		if !((a.HTTPStatus == 410 && a.TerminalReason == "attempt_expired") ||
			(a.HTTPStatus == 409 && a.TerminalReason == "attempt_conflict") ||
			(a.HTTPStatus == 422 && a.TerminalReason == "artifact_rejected")) {
			return false
		}
	default:
		return false
	}

	switch a.QueuePhase {
	case "ready":
		if completionStatus != "success" || a.ReconciliationRequired {
			return false
		}
		if a.HasCiphertext {
			return a.Disposition == "archived_with_ciphertext"
		}
		return a.Disposition == "archived_metadata_only"
	case "report":
		if a.HasCiphertext {
			return false
		}
		if completionStatus == "success" {
			return a.ReconciliationRequired && a.Disposition == "archived_unconfirmed_report"
		}
		return !a.ReconciliationRequired && a.Disposition == "archived_failed_report"
	default:
		return false
	}
}

func (u *Uploader) save(e *entry) error {
	e.Problem = e.Completion.Problem
	if !e.valid() {
		return ErrLocal
	}

	data, err := json.Marshal(e)
	if err != nil || len(data) > maxStateBytes {
		return ErrLocal
	}

	// Only this reserved staging file may be removed after an interrupted save.
	staged := u.statePath() + ".next"
	if err := remove(staged); err != nil {
		return failure.At("remove_staging_file", "pending.json", err)
	}
	if err := securefile.Create(staged, data); err != nil {
		return &safeError{ErrLocal, failure.At("write_staging_file", "pending.json", err)}
	}
	defer remove(staged)
	if err := securefile.ReplaceDurable(staged, u.statePath()); err != nil {
		return &safeError{ErrLocal, failure.At("replace", "pending.json", err)}
	}

	return nil
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return &safeError{ErrLocal, err}
	}

	return nil
}
