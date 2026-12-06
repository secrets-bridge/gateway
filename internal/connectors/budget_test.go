package connectors

import (
	"context"
	"testing"
	"time"
)

// budgetConnector reports the deadline its Check was given and asks for
// want through CheckBudgeter (gateway#33).
type budgetConnector struct {
	fakeConnector
	want time.Duration
	got  time.Duration
}

func (b *budgetConnector) CheckTimeout(time.Duration) time.Duration { return b.want }

func (b *budgetConnector) Check(ctx context.Context) error {
	if dl, ok := ctx.Deadline(); ok {
		b.got = time.Until(dl)
	}
	return nil
}

func TestRegistryCheck_UsesTheConnectorsBudget(t *testing.T) {
	b := &budgetConnector{fakeConnector: fakeConnector{name: "big", kind: KindArgoCD}, want: time.Minute}
	r, err := NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Check(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if b.got < 50*time.Second {
		t.Fatalf("check deadline = %v, want about the 1m budget", b.got)
	}
}

func TestRegistryCheck_BudgetNeverShortensTheBase(t *testing.T) {
	b := &budgetConnector{fakeConnector: fakeConnector{name: "small", kind: KindArgoCD}, want: time.Millisecond}
	r, err := NewRegistry(b)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.RecheckAll(context.Background(), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if b.got < 4*time.Second {
		t.Fatalf("check deadline = %v, want the 5s base", b.got)
	}
}
