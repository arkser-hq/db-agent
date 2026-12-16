package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/fivemanage/db-agent/internal/backup"
	"github.com/fivemanage/db-agent/internal/controlplane"
	"github.com/fivemanage/db-agent/internal/failure"
	"github.com/fivemanage/db-agent/internal/transfer"
)

// Transfers can take longer than a heartbeat interval. Keep their bounded
// sessions in a joined worker so replay never blocks the next liveness poll.
func runHeartbeatTransfers(
	parent context.Context,
	heartbeats func(context.Context, func(controlplane.Result)) error,
	resume func(context.Context) error,
	report func(controlplane.Result),
	output io.Writer,
) error {
	ctx, cancel := context.WithCancel(parent)
	sessions := make(chan struct{}, 1)
	done := make(chan error, 2)
	var workers sync.WaitGroup
	defer func() {
		cancel()
		workers.Wait()
	}()

	workers.Add(2)
	go func() {
		defer workers.Done()

		done <- heartbeats(ctx, func(result controlplane.Result) {
			if report != nil {
				report(result)
			}

			if result.Connection == controlplane.Connected {
				select {
				case sessions <- struct{}{}:
				default:
				}
			}
		})
	}()

	go func() {
		defer workers.Done()

		for {
			select {
			case <-ctx.Done():
				done <- nil
				return
			case <-sessions:
				if ctx.Err() != nil {
					done <- nil
					return
				}

				err := resume(ctx)
				if ctx.Err() != nil {
					done <- nil
					return
				}
				if errors.Is(err, controlplane.ErrCredentialRejected) || errors.Is(err, transfer.ErrLocal) || errors.Is(err, backup.ErrState) {
					done <- err
					return
				}

				if errors.Is(err, backup.ErrConfirmationQueued) {
					fmt.Fprintln(output, "Encrypted backup uploaded; waiting to confirm completion. The agent will retry automatically.")
					failure.Log(output, "backup_retry", err)
				} else if errors.Is(err, transfer.ErrArchived) {
					fmt.Fprintln(output, "Queued backup attempt was rejected by the control plane and archived to unblock new backups; check local backup status.")
					failure.Log(output, "backup_retry", err)
				} else if err != nil && !errors.Is(err, transfer.ErrBusy) && !errors.Is(err, backup.ErrRunning) {
					fmt.Fprintln(output, "Backup transfer remains queued or failed; check local backup status.")
					failure.Log(output, "backup_retry", err)
				}
			}
		}
	}()

	select {
	case <-parent.Done():
		return nil
	case err := <-done:
		return err
	}
}
