package main

import (
	"context"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "idspoof"

// installBoot registers a service that Windows starts from the next boot on.
func installBoot() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if s, err := m.OpenService(serviceName); err == nil {
		defer s.Close()
		c, err := s.Config()
		if err != nil {
			return err
		}
		c.BinaryPathName = windows.EscapeArg(self) + " daemon"
		c.StartType = mgr.StartAutomatic
		return s.UpdateConfig(c)
	}
	s, err := m.CreateService(serviceName, self, mgr.Config{DisplayName: "ID-Spoofer", Description: "Gives this computer a new identity at every start.", StartType: mgr.StartAutomatic}, "daemon")
	if err != nil {
		return fmt.Errorf("registering the service: %w", err)
	}
	return s.Close()
}

func removeBoot() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	if err != nil {
		return err
	}
	defer s.Close()
	return s.Delete()
}

// serveDaemon runs under the service manager, or in a console until Ctrl+C.
func serveDaemon(run func(ctxDone) error) error {
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return untilSignal(run)
	}
	h := &service{run: run}
	if err := svc.Run(serviceName, h); err != nil {
		return err
	}
	return h.err
}

type service struct {
	run func(ctxDone) error
	err error
}

func (s *service) Execute(_ []string, req <-chan svc.ChangeRequest, st chan<- svc.Status) (bool, uint32) {
	st <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- s.run(ctx) }()
	st <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case s.err = <-done:
			if s.err != nil {
				return false, 1
			}
			return false, 0
		case r := <-req:
			switch r.Cmd {
			case svc.Interrogate:
				st <- r.CurrentStatus
			case svc.Stop, svc.Shutdown:
				st <- svc.Status{State: svc.StopPending}
				cancel()
			}
		}
	}
}
