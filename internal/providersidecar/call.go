package providersidecar

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/OpenFieldRemote/OpenFieldRemoteServer/sdk/provider"
)

// executeSidecar owns the one-shot process boundary shared by each supported
// Provider class. Callers validate class-specific input before this function
// and class-specific output after it returns.
func executeSidecar(
	ctx context.Context,
	executable, executableSHA256, protocol string,
	resources []ManifestResource,
	timeout time.Duration,
	calls chan struct{},
	request, response any,
	maxResponseBytes int,
) error {
	if ctx == nil || calls == nil || request == nil || response == nil || maxResponseBytes < 1 || !sidecarProtocolAllowed(protocol) ||
		validateManifestResources(resources, executable) != nil {
		return provider.ErrInvalid
	}
	select {
	case calls <- struct{}{}:
		defer func() { <-calls }()
	case <-ctx.Done():
		return provider.ErrUnavailable
	}
	digest, err := executableDigest(executable)
	if err != nil || subtle.ConstantTimeCompare([]byte(digest), []byte(executableSHA256)) != 1 {
		return provider.ErrUnavailable
	}
	if verifyManifestResources(resources) != nil {
		return provider.ErrUnavailable
	}
	resourceBinding, err := manifestResourceBinding(resources)
	if err != nil {
		return provider.ErrInvalid
	}
	requestJSON, err := json.Marshal(request)
	if err != nil {
		return provider.ErrInvalid
	}
	requestJSON = append(requestJSON, '\n')
	callContext, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	command, err := newSidecarCommand(callContext, executable, executableSHA256, protocol, resourceBinding)
	if err != nil {
		return provider.ErrUnavailable
	}
	command.Dir = filepath.Dir(executable)
	command.Stdin = bytes.NewReader(requestJSON)
	command.Stderr = io.Discard
	command.WaitDelay = time.Second
	prepareSidecarCommand(command)
	stdout, err := command.StdoutPipe()
	if err != nil || command.Start() != nil {
		return provider.ErrUnavailable
	}
	processTree, err := bindSidecarProcessTree(command)
	if err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		return provider.ErrUnavailable
	}
	defer closeSidecarProcessTree(processTree)
	type readResult struct {
		data     []byte
		err      error
		trailing bool
	}
	readComplete := make(chan readResult, 1)
	go func() {
		reader := bufio.NewReaderSize(stdout, maxResponseBytes+1)
		data, readErr := reader.ReadSlice('\n')
		readComplete <- readResult{data: append([]byte(nil), data...), err: readErr, trailing: reader.Buffered() != 0}
	}()
	var result readResult
	select {
	case result = <-readComplete:
	case <-callContext.Done():
		_ = stdout.Close()
		terminateSidecarProcessTree(processTree, command)
		_ = command.Wait()
		return provider.ErrUnavailable
	}
	if result.err != nil {
		_ = stdout.Close()
		if errors.Is(result.err, io.EOF) {
			if waitErr := command.Wait(); !sidecarWaitSucceeded(command, waitErr) {
				return provider.ErrUnavailable
			}
			return provider.ErrInvalid
		}
		terminateSidecarProcessTree(processTree, command)
		_ = command.Wait()
		return provider.ErrInvalid
	}
	if result.trailing || len(result.data) > maxResponseBytes {
		_ = stdout.Close()
		terminateSidecarProcessTree(processTree, command)
		_ = command.Wait()
		return provider.ErrInvalid
	}
	_ = stdout.Close()
	waitComplete := make(chan error, 1)
	go func() { waitComplete <- command.Wait() }()
	select {
	case err = <-waitComplete:
		if !sidecarWaitSucceeded(command, err) {
			return provider.ErrUnavailable
		}
	case <-callContext.Done():
		terminateSidecarProcessTree(processTree, command)
		<-waitComplete
		return provider.ErrUnavailable
	}
	if err := decodeCanonical(result.data, response); err != nil {
		return provider.ErrInvalid
	}
	return nil
}

func sidecarProtocolAllowed(protocol string) bool {
	return protocol == provider.NotificationSidecarProtocol || protocol == provider.OperationsNotificationSidecarProtocol || protocol == provider.RelaySidecarProtocol
}

func sidecarWaitSucceeded(command *exec.Cmd, waitErr error) bool {
	return waitErr == nil || command != nil && command.ProcessState != nil && command.ProcessState.Success()
}
