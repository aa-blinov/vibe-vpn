//go:build windows

package main

import (
	"context"
	"fmt"
	"os"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// runAsService reports whether this process was started by the Service
// Control Manager and, if so, runs the client as a proper Windows
// service until completion. A plain console binary registered with
// sc.exe never answers SCM control requests: `sc stop` then hangs in
// STOP_PENDING until SCM force-kills it, taking the graceful teardown
// (close frame, desync cleanup) with it. Registering a Handler fixes
// that: stop cancels the client context and the client exits through
// the same path as Ctrl-C.
func runAsService() bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false
	}
	handler := &clientServiceHandler{args: clientArgsFromService(os.Args)}
	if err := svc.Run("vibe-vpn", handler); err != nil {
		logServiceEvent(fmt.Sprintf("vibe-vpn service failed: %v", err))
	}
	return true
}

func logServiceEvent(msg string) {
	if elog, err := eventlog.Open("vibe-vpn"); err == nil {
		_ = elog.Error(1, msg)
		_ = elog.Close()
	}
}

type clientServiceHandler struct {
	args []string
}

func (h *clientServiceHandler) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	changes <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() {
		errCh <- runClientCtx(ctx, h.args)
	}()

	changes <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				if err := <-errCh; err != nil {
					return false, 1
				}
				return false, 0
			}
		case err := <-errCh:
			// The client exited on its own (fatal config error, or a
			// ctl stop handled inside runClientCtx). Report the exit
			// code so SCM failure actions apply to real failures only.
			if err != nil {
				return false, 1
			}
			return false, 0
		}
	}
}
