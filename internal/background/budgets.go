package background

import (
	"context"
	"time"

	"luch/internal/application"
)

const (
	statusOperationBudget = 3 * time.Second
	normalOperationBudget = 30 * time.Second
	tunOperationBudget    = 3 * time.Minute
	controlTransportSlack = 5 * time.Second
)

func lifecycleBudget(mode application.RuntimeMode) time.Duration {
	if mode == application.RuntimeModeTUN {
		return tunOperationBudget
	}
	return normalOperationBudget
}

func requestBudget(command string, mode application.RuntimeMode) time.Duration {
	if command == "route" {
		return normalOperationBudget
	}
	if command == "status" {
		return statusOperationBudget
	}
	return lifecycleBudget(mode)
}

func clientBudget(command string) time.Duration {
	if command == "route" {
		return normalOperationBudget + controlTransportSlack
	}
	if command == "status" {
		return statusOperationBudget + controlTransportSlack
	}
	// The client does not trust a prior status snapshot to choose a shorter
	// deadline: the active mode may change between calls. This safely covers a
	// complete TUN transaction and rollback.
	return tunOperationBudget + controlTransportSlack
}

func operationContext(command string, mode application.RuntimeMode) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), requestBudget(command, mode))
}
