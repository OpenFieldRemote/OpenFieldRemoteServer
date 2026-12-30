package securitynotify

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
)

const (
	ReceiverExportChainFormat  = "openfield-security-event-export-chain"
	ReceiverExportChainVersion = 1
)

// ReceiverExportChainSummary is safe for routine CLI output. It proves only
// structural continuity among the supplied, independently valid export pages.
type ReceiverExportChainSummary struct {
	Format            string `json:"format"`
	Version           int    `json:"version"`
	SnapshotHighWater int64  `json:"snapshotHighWater"`
	ThroughSequence   int64  `json:"throughSequence"`
	PageCount         int    `json:"pageCount"`
	BatchCount        int64  `json:"batchCount"`
	EventCount        int64  `json:"eventCount"`
	PagesSHA256       string `json:"pagesSha256"`
}

type receiverExportPageDescriptor struct {
	AfterSequence     int64  `json:"afterSequence"`
	SnapshotHighWater int64  `json:"snapshotHighWater"`
	ThroughSequence   int64  `json:"throughSequence"`
	Truncated         bool   `json:"truncated"`
	BatchCount        int    `json:"batchCount"`
	EventCount        int    `json:"eventCount"`
	BatchesSHA256     string `json:"batchesSha256"`
	FileSHA256        string `json:"fileSha256"`
}

func VerifyReceiverExportDirectory(path string) (ReceiverExportChainSummary, error) {
	if err := validateReceiverExportPath(path); err != nil {
		return ReceiverExportChainSummary{}, err
	}
	directory, err := os.Lstat(path)
	if err != nil || !privateDirectoryInfo(directory) {
		return ReceiverExportChainSummary{}, errors.New("security event export chain must be an owner-private directory")
	}
	entries, err := os.ReadDir(path)
	if err != nil || len(entries) == 0 || len(entries) > maxReceiverBatches {
		return ReceiverExportChainSummary{}, errors.New("security event export chain directory is invalid")
	}
	descriptors := make([]receiverExportPageDescriptor, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return ReceiverExportChainSummary{}, errors.New("security event export chain contains a non-file entry")
		}
		pagePath := filepath.Join(path, entry.Name())
		data, err := ReadReceiverExportFile(pagePath)
		if err != nil {
			return ReceiverExportChainSummary{}, errors.New("read security event export chain page")
		}
		summary, err := VerifyReceiverExport(data)
		if err != nil {
			return ReceiverExportChainSummary{}, errors.New("verify security event export chain page")
		}
		fileDigest := sha256.Sum256(data)
		descriptors = append(descriptors, receiverExportPageDescriptor{
			AfterSequence: summary.AfterSequence, SnapshotHighWater: summary.SnapshotHighWater,
			ThroughSequence: summary.ThroughSequence, Truncated: summary.Truncated,
			BatchCount: summary.BatchCount, EventCount: summary.EventCount, BatchesSHA256: summary.BatchesSHA256,
			FileSHA256: "sha256-" + hex.EncodeToString(fileDigest[:]),
		})
	}
	sort.Slice(descriptors, func(i, j int) bool {
		if descriptors[i].AfterSequence == descriptors[j].AfterSequence {
			return descriptors[i].ThroughSequence < descriptors[j].ThroughSequence
		}
		return descriptors[i].AfterSequence < descriptors[j].AfterSequence
	})
	if descriptors[0].AfterSequence != 0 {
		return ReceiverExportChainSummary{}, errors.New("security event export chain does not start at zero")
	}
	snapshotHighWater := descriptors[0].SnapshotHighWater
	expectedAfter := int64(0)
	var batchCount, eventCount int64
	for index, descriptor := range descriptors {
		last := index == len(descriptors)-1
		if descriptor.SnapshotHighWater != snapshotHighWater || descriptor.AfterSequence != expectedAfter ||
			(!last && (!descriptor.Truncated || descriptor.ThroughSequence <= descriptor.AfterSequence)) ||
			(last && (descriptor.Truncated || descriptor.ThroughSequence != snapshotHighWater)) {
			return ReceiverExportChainSummary{}, errors.New("security event export chain is not complete and continuous")
		}
		expectedAfter = descriptor.ThroughSequence
		batchCount += int64(descriptor.BatchCount)
		eventCount += int64(descriptor.EventCount)
		if batchCount > maxReceiverBatches || eventCount > maxReceiverBatches*maxDeliveryBatchSize {
			return ReceiverExportChainSummary{}, errors.New("security event export chain exceeds receiver capacity")
		}
	}
	if batchCount != snapshotHighWater || expectedAfter != snapshotHighWater {
		return ReceiverExportChainSummary{}, errors.New("security event export chain aggregate is inconsistent")
	}
	canonicalDescriptors, err := json.Marshal(descriptors)
	if err != nil {
		return ReceiverExportChainSummary{}, errors.New("encode security event export chain summary")
	}
	pagesDigest := sha256.Sum256(canonicalDescriptors)
	return ReceiverExportChainSummary{
		Format: ReceiverExportChainFormat, Version: ReceiverExportChainVersion,
		SnapshotHighWater: snapshotHighWater, ThroughSequence: expectedAfter,
		PageCount: len(descriptors), BatchCount: batchCount, EventCount: eventCount,
		PagesSHA256: "sha256-" + hex.EncodeToString(pagesDigest[:]),
	}, nil
}
