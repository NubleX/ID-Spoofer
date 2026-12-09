package vpn

import (
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ServiceUser has no meaning on Windows; children share our account.
const ServiceUser = ""

func confine(cmd *exec.Cmd, _ string) error {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	return nil
}

var (
	jobOnce sync.Once
	job     windows.Handle
)

// adopt puts the child into a job that Windows ends together with us.
func adopt(cmd *exec.Cmd) {
	jobOnce.Do(func() {
		h, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return
		}
		info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{BasicLimitInformation: windows.JOBOBJECT_BASIC_LIMIT_INFORMATION{LimitFlags: windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE}}
		if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err == nil {
			job = h
		}
	})
	if job == 0 {
		return
	}
	if p, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); err == nil {
		windows.AssignProcessToJobObject(job, p)
		windows.CloseHandle(p)
	}
}

func terminate(p *os.Process) { p.Kill() }

func workDir(base, kind, _ string) (string, error) { return os.MkdirTemp(base, kind+"-") }

func keepDir(base, kind, _ string) (string, error) {
	dir := filepath.Join(base, kind)
	return dir, os.MkdirAll(dir, 0o700)
}

func handOver(dir, name, body string) (string, error) {
	p := filepath.Join(dir, name)
	return p, os.WriteFile(p, []byte(body), 0o600)
}

func lookupHome(string) string { return "" }
