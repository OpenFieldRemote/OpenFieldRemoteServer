package securitynotify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ExportCompleteDirectory streams one complete, fixed receiver snapshot into a
// private staging directory, verifies the resulting chain, and atomically
// installs it without replacing an existing target.
func (s *ReceiverStore) ExportCompleteDirectory(ctx context.Context, target string, limit int) (ReceiverExportChainSummary, error) {
	if s == nil || s.db == nil || !s.readOnly || !s.hasExportSequence || limit < 1 || limit > MaxReceiverExportLimit {
		return ReceiverExportChainSummary{}, ErrReceiverInvalid
	}
	if err := validateReceiverExportPath(target); err != nil {
		return ReceiverExportChainSummary{}, err
	}
	parent := filepath.Dir(target)
	parentInfo, err := os.Lstat(parent)
	if err != nil || !privateDirectoryInfo(parentInfo) {
		return ReceiverExportChainSummary{}, errors.New("security event export target parent must be owner-private")
	}
	if _, err := os.Lstat(target); err == nil {
		return ReceiverExportChainSummary{}, ErrReceiverConflict
	} else if !errors.Is(err, os.ErrNotExist) {
		return ReceiverExportChainSummary{}, errors.New("inspect security event export target")
	}
	staging, err := os.MkdirTemp(parent, ".openfield-security-export-")
	if err != nil {
		return ReceiverExportChainSummary{}, fmt.Errorf("%w: create export staging directory", ErrReceiverStorage)
	}
	installed := false
	defer func() {
		if !installed {
			_ = os.RemoveAll(staging)
		}
	}()
	if err := os.Chmod(staging, 0o700); err != nil {
		return ReceiverExportChainSummary{}, fmt.Errorf("%w: protect export staging directory", ErrReceiverStorage)
	}
	afterSequence := int64(0)
	snapshotHighWater := int64(-1)
	for pageIndex := int64(1); pageIndex <= maxReceiverBatches; pageIndex++ {
		if err := ctx.Err(); err != nil {
			return ReceiverExportChainSummary{}, fmt.Errorf("%w: export cancelled", ErrReceiverStorage)
		}
		data, summary, err := s.ExportPage(ctx, afterSequence, snapshotHighWater, limit)
		if err != nil {
			return ReceiverExportChainSummary{}, err
		}
		if snapshotHighWater == -1 {
			snapshotHighWater = summary.SnapshotHighWater
		}
		if summary.SnapshotHighWater != snapshotHighWater || summary.AfterSequence != afterSequence {
			return ReceiverExportChainSummary{}, fmt.Errorf("%w: export snapshot changed", ErrReceiverStorage)
		}
		pagePath := filepath.Join(staging, fmt.Sprintf("page-%06d.json", pageIndex))
		if err := WriteReceiverExportExclusive(pagePath, data); err != nil {
			return ReceiverExportChainSummary{}, fmt.Errorf("%w: write export page", ErrReceiverStorage)
		}
		afterSequence = summary.ThroughSequence
		if !summary.Truncated {
			break
		}
		if afterSequence >= snapshotHighWater || pageIndex == maxReceiverBatches {
			return ReceiverExportChainSummary{}, fmt.Errorf("%w: export did not converge", ErrReceiverStorage)
		}
	}
	chain, err := VerifyReceiverExportDirectory(staging)
	if err != nil || chain.SnapshotHighWater != snapshotHighWater || chain.ThroughSequence != snapshotHighWater {
		return ReceiverExportChainSummary{}, fmt.Errorf("%w: verify staged export chain", ErrReceiverStorage)
	}
	if err := syncReceiverExportDirectory(staging); err != nil {
		return ReceiverExportChainSummary{}, fmt.Errorf("%w: sync export staging directory", ErrReceiverStorage)
	}
	if err := renameReceiverExportDirectoryNoReplace(staging, target); err != nil {
		return ReceiverExportChainSummary{}, fmt.Errorf("%w: install export directory", ErrReceiverStorage)
	}
	installed = true
	if err := syncReceiverExportDirectory(parent); err != nil {
		return ReceiverExportChainSummary{}, fmt.Errorf("%w: sync export target parent", ErrReceiverStorage)
	}
	return chain, nil
}
