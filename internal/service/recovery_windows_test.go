package service

import (
	"errors"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc/mgr"
)

type recordedRecovery struct {
	actions []mgr.RecoveryAction
	flag    bool
	reset   uint32
	flagErr error
}

func (r *recordedRecovery) RecoveryActions() ([]mgr.RecoveryAction, error) {
	return r.actions, nil
}

func (r *recordedRecovery) SetRecoveryActionsOnNonCrashFailures(flag bool) error {
	r.flag = flag
	return r.flagErr
}

func (r *recordedRecovery) SetRecoveryActions(actions []mgr.RecoveryAction, reset uint32) error {
	r.actions, r.reset = actions, reset
	return nil
}

func TestEnsureRecoverySetsBoundedDefaultsAndPreservesExistingActions(t *testing.T) {
	recovery := &recordedRecovery{}
	if err := ensureRecovery(recovery); err != nil {
		t.Fatal(err)
	}
	expected := []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.NoAction},
	}
	if !recovery.flag || !slices.Equal(recovery.actions, expected) || recovery.reset != 86400 {
		t.Fatalf("unexpected recovery defaults: %+v", recovery)
	}

	custom := &recordedRecovery{actions: []mgr.RecoveryAction{{Type: mgr.NoAction}}, reset: 300}
	if err := ensureRecovery(custom); err != nil {
		t.Fatal(err)
	}
	if custom.flag || !slices.Equal(custom.actions, []mgr.RecoveryAction{{Type: mgr.NoAction}}) || custom.reset != 300 {
		t.Fatalf("existing recovery settings changed: %+v", custom)
	}
}

func TestEnsureRecoveryCanRetryAfterFlagWriteFailure(t *testing.T) {
	errDenied := errors.New("cannot set flag")
	recovery := &recordedRecovery{flagErr: errDenied}
	if err := ensureRecovery(recovery); !errors.Is(err, errDenied) || len(recovery.actions) != 0 {
		t.Fatalf("partially configured recovery: %+v, %v", recovery, err)
	}
	recovery.flagErr = nil
	if err := ensureRecovery(recovery); err != nil || len(recovery.actions) == 0 {
		t.Fatalf("recovery could not be retried: %+v, %v", recovery, err)
	}
}
