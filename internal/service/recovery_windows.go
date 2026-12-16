package service

import (
	"time"

	"github.com/fivemanage/db-agent/internal/failure"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// EnsureRecovery configures the default policy on the first service start,
// including after upgrades, while preserving administrator-defined actions.
func EnsureRecovery() error {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return failure.At("open_service_manager", "", err)
	}
	defer windows.CloseServiceHandle(scm)

	name, err := windows.UTF16PtrFromString(Name)
	if err != nil {
		return err
	}
	handle, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_CONFIG|windows.SERVICE_CHANGE_CONFIG|windows.SERVICE_START)
	if err != nil {
		return failure.At("open_service", "", err)
	}
	service := &mgr.Service{Handle: handle}
	defer service.Close()
	return ensureRecovery(service)
}

type recoverySettings interface {
	RecoveryActions() ([]mgr.RecoveryAction, error)
	SetRecoveryActionsOnNonCrashFailures(bool) error
	SetRecoveryActions([]mgr.RecoveryAction, uint32) error
}

func ensureRecovery(service recoverySettings) error {
	actions, err := service.RecoveryActions()
	if err != nil {
		return failure.At("read_service_recovery", "", err)
	}
	if len(actions) != 0 {
		return nil
	}

	// The agent exits with a nonzero service status after an internal failure.
	// Configure the flag first so a partial failure can be retried next start.
	if err := service.SetRecoveryActionsOnNonCrashFailures(true); err != nil {
		return failure.At("set_service_failure_flag", "", err)
	}
	actions = []mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
		{Type: mgr.NoAction},
	}
	if err := service.SetRecoveryActions(actions, uint32((24*time.Hour)/time.Second)); err != nil {
		return failure.At("set_service_recovery_actions", "", err)
	}
	return nil
}
