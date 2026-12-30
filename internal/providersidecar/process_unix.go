//go:build darwin || linux

package providersidecar

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"syscall"

	"golang.org/x/sys/unix"
)

const supervisorArgument = "__openfield_provider_sidecar_supervisor_v1"

func init() {
	if len(os.Args) == 2 && os.Args[1] == supervisorArgument {
		os.Exit(runSidecarSupervisor())
	}
}

func newSidecarCommand(ctx context.Context, executable, digest, protocol, resourceBinding string) (*exec.Cmd, error) {
	if !sidecarProtocolAllowed(protocol) || !validManifestResourceBinding(resourceBinding) {
		return nil, errors.New("Provider sidecar protocol is unsupported")
	}
	runner, err := os.Executable()
	if err != nil {
		return nil, err
	}
	if _, err := executableDigest(runner); err != nil {
		return nil, errors.New("Provider sidecar supervisor executable is not protected")
	}
	command := exec.CommandContext(ctx, runner, supervisorArgument)
	command.Env = []string{
		"OPENFIELD_INTERNAL_PROVIDER_EXECUTABLE=" + executable,
		"OPENFIELD_INTERNAL_PROVIDER_SHA256=" + digest,
		"OPENFIELD_INTERNAL_PROVIDER_PROTOCOL=" + protocol,
		"OPENFIELD_INTERNAL_PROVIDER_RESOURCE_BINDING=" + resourceBinding,
	}
	return command, nil
}

func runSidecarSupervisor() int {
	executable := os.Getenv("OPENFIELD_INTERNAL_PROVIDER_EXECUTABLE")
	wantDigest := os.Getenv("OPENFIELD_INTERNAL_PROVIDER_SHA256")
	protocol := os.Getenv("OPENFIELD_INTERNAL_PROVIDER_PROTOCOL")
	resourceBinding := os.Getenv("OPENFIELD_INTERNAL_PROVIDER_RESOURCE_BINDING")
	digest, err := executableDigest(executable)
	if err != nil || digest != wantDigest || !sidecarProtocolAllowed(protocol) || !validManifestResourceBinding(resourceBinding) {
		return 111
	}
	limits := []struct {
		resource int
		value    uint64
	}{
		{unix.RLIMIT_CPU, MaxCPUSeconds}, {unix.RLIMIT_NOFILE, MaxOpenFiles},
		{unix.RLIMIT_FSIZE, MaxFileBytes}, {unix.RLIMIT_CORE, 0},
	}
	for _, limit := range limits {
		value := &unix.Rlimit{Cur: limit.value, Max: limit.value}
		if err := unix.Setrlimit(limit.resource, value); err != nil {
			return 111
		}
	}
	environment := []string{
		"LANG=C", "LC_ALL=C", "OPENFIELD_PROVIDER_PROTOCOL=" + protocol,
		"OPENFIELD_PROVIDER_RESOURCE_BUDGET=" + strconv.Itoa(ResourceBudgetVersion),
		ResourceBindingEnvironment + "=" + resourceBinding,
	}
	if err := syscall.Exec(executable, []string{executable}, environment); err != nil {
		return 111
	}
	return 111
}

type sidecarProcessTree struct {
	processGroupID int
}

func prepareSidecarCommand(command *exec.Cmd) {
	// A new process group lets timeout and final cleanup address descendants,
	// not only the shell or Provider root process.
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

func bindSidecarProcessTree(command *exec.Cmd) (sidecarProcessTree, error) {
	return sidecarProcessTree{processGroupID: command.Process.Pid}, nil
}

func terminateSidecarProcessTree(tree sidecarProcessTree, command *exec.Cmd) {
	if tree.processGroupID > 0 {
		_ = syscall.Kill(-tree.processGroupID, syscall.SIGKILL)
	}
	if command != nil && command.Process != nil {
		_ = command.Process.Kill()
	}
}

func closeSidecarProcessTree(tree sidecarProcessTree) {
	// A Provider that returns while leaving children behind cannot retain them.
	if tree.processGroupID > 0 {
		_ = syscall.Kill(-tree.processGroupID, syscall.SIGKILL)
	}
}
