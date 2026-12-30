//go:build !darwin && !linux && !windows

package providersidecar

import (
	"context"
	"errors"
	"os/exec"
)

type sidecarProcessTree struct{}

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

func prepareSidecarCommand(*exec.Cmd) {}
func bindSidecarProcessTree(*exec.Cmd) (sidecarProcessTree, error) {
	return sidecarProcessTree{}, nil
}
func terminateSidecarProcessTree(_ sidecarProcessTree, command *exec.Cmd) {
	if command != nil && command.Process != nil {
		_ = command.Process.Kill()
	}
}
func closeSidecarProcessTree(sidecarProcessTree) {}
