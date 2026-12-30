package providersidecar

const (
	ResourceBudgetVersion = 1
	MaxConcurrentCalls    = 1
	MaxCPUSeconds         = 10
	MaxMemoryBytes        = 1 << 30
	MaxOpenFiles          = 64
	MaxFileBytes          = 64 << 10
	MaxWindowsProcesses   = 4
)
