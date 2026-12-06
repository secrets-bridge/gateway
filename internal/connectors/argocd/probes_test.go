package argocd

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/secrets-bridge/gateway/internal/connectors"
)

// Tests for gateway#33: the self-check of a connector with many static
// targets fits its timeout, the per-target probes run probeConcurrency
// at a time, one target's probes stay in order, and a found write grant
// wins over an unproven probe.

// slowClient answers every can-i "no" after delay, except the probes
// whose key is in yes or fail, and records how many probes run at once
// and the order of each object's probes.
type slowClient struct {
	delay    time.Duration
	yes      map[string]bool
	fail     map[string]bool
	inFlight atomic.Int32
	maxSeen  atomic.Int32
	mu       sync.Mutex
	byObject map[string][]string
	total    int
}

func (s *slowClient) GetApplication(context.Context, string, string) (*Application, error) {
	return nil, ErrNotFound
}

func (s *slowClient) GetUserInfo(context.Context) (UserInfo, error) {
	return UserInfo{LoggedIn: true}, nil
}

func (s *slowClient) CanI(ctx context.Context, p Probe) (bool, error) {
	n := s.inFlight.Add(1)
	defer s.inFlight.Add(-1)
	for {
		m := s.maxSeen.Load()
		if n <= m || s.maxSeen.CompareAndSwap(m, n) {
			break
		}
	}
	s.mu.Lock()
	if s.byObject == nil {
		s.byObject = map[string][]string{}
	}
	s.byObject[p.Object] = append(s.byObject[p.Object], p.Resource+" "+p.Action)
	s.total++
	s.mu.Unlock()
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return false, ErrTimeout
	}
	k := probeKey(p)
	if s.fail[k] {
		return false, ErrUnreachable
	}
	return s.yes[k], nil
}

// manyTargets is a connector with n static targets in tenant-a whose
// AppProject a verified read has already recorded, so Check probes
// every one of them, and the startup read is done.
func manyTargets(g appClient, n int) *Connector {
	c := &Connector{
		name:        "argocd-main",
		client:      g,
		projects:    allowed,
		apps:        make(map[string]AppBinding, n),
		probed:      make(map[string]string, n),
		proven:      make(map[string]bool, n),
		startupRead: true,
		now:         func() time.Time { return time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC) },
	}
	for i := range n {
		id := fmt.Sprintf("app-%03d", i)
		c.apps[id] = AppBinding{ID: id, Name: id}
		c.targets = append(c.targets, connectors.TargetInfo{ID: id, Name: id})
		c.probed[id] = "tenant-a"
	}
	return c
}

func TestCheck_ManyStaticTargetsFitTheBootTimeout(t *testing.T) {
	// 100 targets x 10 probes x 2 ms is 2 s one after another, over the
	// 1 s base timeout used here. Run probeConcurrency at a time with a
	// timeout sized to the probe count, the boot check passes.
	g := &slowClient{delay: 2 * time.Millisecond}
	r, err := connectors.NewRegistry(manyTargets(g, 100))
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Check(context.Background(), time.Second); err != nil {
		t.Fatalf("boot check: %v", err)
	}
	if !r.Verified() {
		t.Fatal("not verified after a passing check")
	}
	if got := g.total; got < 100*10 {
		t.Fatalf("asked %d probes, want every target's (>= 1000)", got)
	}
}

func TestCheck_TargetProbesRunConcurrentlyWithinTheLimit(t *testing.T) {
	g := &slowClient{delay: 5 * time.Millisecond}
	c := manyTargets(g, 20)
	if err := c.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	if got := g.maxSeen.Load(); got != probeConcurrency {
		t.Fatalf("max probes at once = %d, want %d", got, probeConcurrency)
	}
}

func TestCheck_OneTargetsProbesStayInOrder(t *testing.T) {
	g := &slowClient{delay: time.Millisecond}
	c := manyTargets(g, 12)
	if err := c.Check(context.Background()); err != nil {
		t.Fatalf("check: %v", err)
	}
	want := TargetProbes("tenant-a", AppBinding{Name: "app-007"})
	g.mu.Lock()
	got := g.byObject["tenant-a/app-007"]
	g.mu.Unlock()
	if len(got) != len(want) {
		t.Fatalf("probes for app-007 = %v", got)
	}
	for i, p := range want {
		if got[i] != p.Resource+" "+p.Action {
			t.Fatalf("probe %d = %q, want %q (order matters: sync before rollback)", i, got[i], p.Resource+" "+p.Action)
		}
	}
}

func TestCheck_WriteGrantOnAnyTargetIsOverPrivileged(t *testing.T) {
	g := &slowClient{delay: time.Millisecond, yes: map[string]bool{"applications sync tenant-a/app-013": true}}
	c := manyTargets(g, 20)
	err := c.Check(context.Background())
	if !errors.Is(err, connectors.ErrOverPrivileged) {
		t.Fatalf("err = %v, want ErrOverPrivileged", err)
	}
	if !c.isOver() {
		t.Fatal("over-privilege not recorded as sticky")
	}
}

func TestCheck_ProbeFailureFailsClosed(t *testing.T) {
	g := &slowClient{delay: time.Millisecond, fail: map[string]bool{"applications delete tenant-a/app-004": true}}
	err := manyTargets(g, 20).Check(context.Background())
	if !errors.Is(err, connectors.ErrPrivilegeUnproven) {
		t.Fatalf("err = %v, want ErrPrivilegeUnproven", err)
	}
}

func TestCheck_RunningOutOfTimeIsUnproven(t *testing.T) {
	g := &slowClient{delay: 50 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	err := manyTargets(g, 50).Check(ctx)
	if !errors.Is(err, connectors.ErrPrivilegeUnproven) || errors.Is(err, connectors.ErrOverPrivileged) {
		t.Fatalf("err = %v, want ErrPrivilegeUnproven", err)
	}
}

func TestFirstCheckError_PrefersOverPrivileged(t *testing.T) {
	unproven := fmt.Errorf("probe failed: %w", connectors.ErrPrivilegeUnproven)
	over := fmt.Errorf("may sync: %w", connectors.ErrOverPrivileged)
	if got := firstCheckError([]error{nil, unproven, over}, nil); got != over {
		t.Fatalf("got %v, want the over-privileged error", got)
	}
	if got := firstCheckError([]error{nil, unproven, nil}, nil); got != unproven {
		t.Fatalf("got %v, want the first error", got)
	}
	if got := firstCheckError([]error{nil, nil}, nil); got != nil {
		t.Fatalf("got %v, want nil", got)
	}
	got := firstCheckError([]error{nil, nil}, context.DeadlineExceeded)
	if !errors.Is(got, connectors.ErrPrivilegeUnproven) || !strings.Contains(got.Error(), "ran out of time") {
		t.Fatalf("got %v, want an unproven timeout", got)
	}
}

func TestCheckTimeout_GrowsWithTargetsAndIsCapped(t *testing.T) {
	base := 10 * time.Second
	small := manyTargets(&slowClient{}, 1).CheckTimeout(base)
	big := manyTargets(&slowClient{}, 100).CheckTimeout(base)
	if small < base || big <= small {
		t.Fatalf("small = %v big = %v: want base <= small < big", small, big)
	}
	if huge := manyTargets(&slowClient{}, 5000).CheckTimeout(base); huge != maxCheckTimeout {
		t.Fatalf("huge = %v, want the cap %v", huge, maxCheckTimeout)
	}
	if got := manyTargets(&slowClient{}, 1).CheckTimeout(10 * time.Minute); got != 10*time.Minute {
		t.Fatalf("a base above the cap is kept: got %v", got)
	}
}
