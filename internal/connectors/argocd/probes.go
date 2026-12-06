package argocd

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/secrets-bridge/gateway/internal/connectors"
)

// probeConcurrency is how many targets have their can-i probes asked at
// the same time during Check (gateway#33). Argo CD has no batch can-i,
// so a connector with many targets sends many requests; asking them one
// after another made the self-check outgrow its timeout at a few dozen
// targets. The probes of one target still go in order, because the
// rollback exception in ask relies on sync being asked first.
const probeConcurrency = 4

// Check budget (gateway#33). CheckTimeout gives the self-check the base
// timeout plus checkRequestBudget for every request it sends one after
// another, counting the per-target probes in rounds of probeConcurrency,
// up to maxCheckTimeout.
const (
	checkRequestBudget = 200 * time.Millisecond
	maxCheckTimeout    = 2 * time.Minute
)

// proveEach runs prove for every index in [0, n) with at most
// probeConcurrency running at once. Once any call fails, no new call
// starts; calls already running finish. It returns the error of the
// lowest index that failed with connectors.ErrOverPrivileged, and
// otherwise the error of the lowest index that failed, so a found
// write grant is never reported as a mere unproven check.
func proveEach(ctx context.Context, n int, prove func(ctx context.Context, i int) error) error {
	if n == 0 {
		return nil
	}
	errs := make([]error, n)
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		failed bool
	)
	sem := make(chan struct{}, probeConcurrency)
	for i := range n {
		sem <- struct{}{}
		mu.Lock()
		stop := failed
		mu.Unlock()
		if stop || ctx.Err() != nil {
			<-sem
			break
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if err := prove(ctx, i); err != nil {
				errs[i] = err
				mu.Lock()
				failed = true
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return firstCheckError(errs, ctx.Err())
}

// firstCheckError picks the error proveEach reports: the first
// ErrOverPrivileged, else the first error, else ctxErr (the self-check
// ran out of time before every target was asked), else nil.
func firstCheckError(errs []error, ctxErr error) error {
	for _, err := range errs {
		if errors.Is(err, connectors.ErrOverPrivileged) {
			return err
		}
	}
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	if ctxErr != nil {
		return errors.Join(errors.New("argocd: self-check ran out of time before every target was probed"),
			&connectors.CheckFailure{Check: "target probes", Kind: connectors.FailureTimeout}, connectors.ErrPrivilegeUnproven)
	}
	return nil
}

// CheckTimeout is the time Check may take, given base for a connector
// with no targets (gateway#33). Check sends, one after another: the
// userinfo read, the read probe, the AppProject probes, and on the first
// Check one startup read per static target. The per-target probes of
// static and bound discovered targets go probeConcurrency at a time.
func (c *Connector) CheckTimeout(base time.Duration) time.Duration {
	serial := 2 + len(c.projects)*len(ProjectProbes("p")) + len(c.apps)
	parallel := 0
	for _, b := range c.apps {
		parallel += len(TargetProbes("p", b))
	}
	if c.disc.enabled {
		for _, t := range c.boundDiscovered() {
			parallel += len(DiscoveredProbes(DiscoveredApp{Project: t.AppProject, Namespace: t.Namespace, Name: t.Name}))
		}
	}
	rounds := serial + (parallel+probeConcurrency-1)/probeConcurrency
	d := base + time.Duration(rounds)*checkRequestBudget
	if d > maxCheckTimeout {
		d = maxCheckTimeout
	}
	if d < base {
		d = base
	}
	return d
}
