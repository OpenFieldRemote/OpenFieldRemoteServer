//go:build windows

package providersidecar

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type sidecarProcessTree struct {
	job windows.Handle
}

func newSidecarCommand(ctx context.Context, executable, _ string, protocol, resourceBinding string) (*exec.Cmd, error) {
	if !sidecarProtocolAllowed(protocol) || !validManifestResourceBinding(resourceBinding) {
		return nil, errors.New("Provider sidecar protocol is unsupported")
	}
	command := exec.CommandContext(ctx, executable)
	command.Env = []string{
		"LANG=C", "LC_ALL=C", "OPENFIELD_PROVIDER_PROTOCOL=" + protocol,
		"OPENFIELD_PROVIDER_RESOURCE_BUDGET=1",
		ResourceBindingEnvironment + "=" + resourceBinding,
	}
	return command, nil
}

func prepareSidecarCommand(command *exec.Cmd) {
	// Go's Windows launcher already uses PROC_THREAD_ATTRIBUTE_HANDLE_LIST for
	// only stdin/stdout/stderr. CREATE_SUSPENDED keeps third-party code from
	// running until the root process is inside the kill-on-close Job.
	command.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_SUSPENDED, HideWindow: true}
}

func bindSidecarProcessTree(command *exec.Cmd) (sidecarProcessTree, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return sidecarProcessTree{}, fmt.Errorf("create Provider sidecar job: %w", err)
	}
	jobInfo := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	jobInfo.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
		windows.JOB_OBJECT_LIMIT_PROCESS_TIME | windows.JOB_OBJECT_LIMIT_ACTIVE_PROCESS | windows.JOB_OBJECT_LIMIT_PROCESS_MEMORY
	jobInfo.BasicLimitInformation.PerProcessUserTimeLimit = int64(MaxCPUSeconds * 10_000_000)
	jobInfo.BasicLimitInformation.ActiveProcessLimit = MaxWindowsProcesses
	jobInfo.ProcessMemoryLimit = MaxMemoryBytes
	if _, err := windows.SetInformationJobObject(
		job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&jobInfo)), uint32(unsafe.Sizeof(jobInfo)),
	); err != nil {
		_ = windows.CloseHandle(job)
		return sidecarProcessTree{}, fmt.Errorf("configure Provider sidecar job: %w", err)
	}
	process, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION,
		false, uint32(command.Process.Pid),
	)
	if err != nil {
		_ = windows.CloseHandle(job)
		return sidecarProcessTree{}, fmt.Errorf("open Provider sidecar process: %w", err)
	}
	defer windows.CloseHandle(process)
	if err := windows.AssignProcessToJobObject(job, process); err != nil {
		_ = windows.CloseHandle(job)
		return sidecarProcessTree{}, fmt.Errorf("bind Provider sidecar process tree: %w", err)
	}
	if err := resumeSuspendedSidecar(uint32(command.Process.Pid)); err != nil {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		return sidecarProcessTree{}, err
	}
	return sidecarProcessTree{job: job}, nil
}

func resumeSuspendedSidecar(processID uint32) error {
	snapshot, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return fmt.Errorf("snapshot Provider sidecar threads: %w", err)
	}
	defer windows.CloseHandle(snapshot)
	entry := windows.ThreadEntry32{Size: uint32(unsafe.Sizeof(windows.ThreadEntry32{}))}
	if err := windows.Thread32First(snapshot, &entry); err != nil {
		return fmt.Errorf("enumerate Provider sidecar threads: %w", err)
	}
	threadID := uint32(0)
	for {
		if entry.OwnerProcessID == processID {
			if threadID != 0 {
				return errors.New("suspended Provider sidecar has multiple initial threads")
			}
			threadID = entry.ThreadID
		}
		err = windows.Thread32Next(snapshot, &entry)
		if err == nil {
			continue
		}
		if errors.Is(err, windows.ERROR_NO_MORE_FILES) {
			break
		}
		return fmt.Errorf("enumerate Provider sidecar threads: %w", err)
	}
	if threadID == 0 {
		return errors.New("suspended Provider sidecar initial thread is unavailable")
	}
	thread, err := windows.OpenThread(windows.THREAD_SUSPEND_RESUME, false, threadID)
	if err != nil {
		return fmt.Errorf("open Provider sidecar initial thread: %w", err)
	}
	defer windows.CloseHandle(thread)
	previous, err := windows.ResumeThread(thread)
	if err != nil || previous != 1 {
		return errors.New("resume Provider sidecar initial thread failed closed")
	}
	return nil
}

func terminateSidecarProcessTree(tree sidecarProcessTree, command *exec.Cmd) {
	if tree.job != 0 {
		_ = windows.TerminateJobObject(tree.job, 1)
	}
	if command != nil && command.Process != nil {
		_ = command.Process.Kill()
	}
}

func closeSidecarProcessTree(tree sidecarProcessTree) {
	if tree.job != 0 {
		_ = windows.CloseHandle(tree.job)
	}
}
