package background

import (
	"testing"

	"luch/internal/application"
)

func TestOperationBudgetsCoverManagerTransactionsBeforeClientDeadline(t *testing.T) {
	if statusOperationBudget <= 0 || normalOperationBudget <= statusOperationBudget ||
		tunOperationBudget <= normalOperationBudget {
		t.Fatalf(
			"invalid budgets: status=%s normal=%s tun=%s",
			statusOperationBudget, normalOperationBudget, tunOperationBudget,
		)
	}
	if got := lifecycleBudget(application.RuntimeModeNormal); got != normalOperationBudget {
		t.Fatalf("normal lifecycle budget = %s", got)
	}
	if got := lifecycleBudget(application.RuntimeModeTUN); got != tunOperationBudget {
		t.Fatalf("TUN lifecycle budget = %s", got)
	}
	for _, command := range []string{"reload", "apply", "stop"} {
		if got := clientBudget(command); got <= requestBudget(command, application.RuntimeModeTUN) {
			t.Fatalf("client %s budget %s does not exceed manager TUN budget", command, got)
		}
	}
	if got := clientBudget("status"); got <= statusOperationBudget {
		t.Fatalf("client status budget %s does not exceed manager budget", got)
	}
}

func TestControlRequestRequiresExpectedIDOnlyForApply(t *testing.T) {
	validID := "00112233445566778899aabbccddeeff"
	if err := validateControlRequest(controlRequest{Command: "apply", ExpectedEndpointID: validID, ExpectedTarget: "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}); err != nil {
		t.Fatal(err)
	}
	for _, request := range []controlRequest{
		{Command: "apply"},
		{Command: "apply", ExpectedEndpointID: "not-an-id"},
		{Command: "reload", ExpectedEndpointID: validID},
		{Command: "unknown"},
	} {
		if err := validateControlRequest(request); err == nil {
			t.Fatalf("invalid request was accepted: %+v", request)
		}
	}
}
