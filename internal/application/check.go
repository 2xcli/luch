package application

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"sync"
	"time"

	"luch/internal/domain"
)

const (
	checkWorkerLimit  = 4
	checkProbeTimeout = 15 * time.Second
)

type ProbeFailure string

const (
	ProbeFailureCanceled ProbeFailure = "canceled"
	ProbeFailureTimeout  ProbeFailure = "timeout"
	ProbeFailureXray     ProbeFailure = "xray"
	ProbeFailureNetwork  ProbeFailure = "network"
	ProbeFailureTLS      ProbeFailure = "tls"
	ProbeFailureHTTP     ProbeFailure = "http"
)

type ProbeRequest struct {
	Endpoint  domain.Endpoint
	XrayPath  string
	TargetURL string
}

type CheckGuard interface {
	Close() error
}

type ProbeMeasurement struct {
	Latency time.Duration
}

type ProbeError struct {
	Failure ProbeFailure
	Err     error
}

func NewProbeError(failure ProbeFailure, err error) error {
	return &ProbeError{Failure: failure, Err: err}
}

func (e *ProbeError) Error() string {
	if e == nil {
		return "probe failed"
	}
	if e.Err == nil {
		return string(e.Failure)
	}
	return e.Err.Error()
}

func (e *ProbeError) Unwrap() error { return e.Err }

type ProbeStatus string

const (
	ProbeStatusReady  ProbeStatus = "ready"
	ProbeStatusFailed ProbeStatus = "failed"
)

type ProbeResult struct {
	Source  string
	Number  int
	Name    string
	Status  ProbeStatus
	Latency time.Duration
	Failure ProbeFailure
}

type CheckSummary struct {
	TargetHost string
	Results    []ProbeResult
	Succeeded  int
	Failed     int
}

type CheckFailedError struct {
	Failed int
	Total  int
}

func (e *CheckFailedError) Error() string {
	return fmt.Sprintf("%d of %d server checks failed", e.Failed, e.Total)
}

type probeCandidate struct {
	source   string
	number   int
	endpoint domain.Endpoint
}

func (s *Service) CheckSelected(ctx context.Context, control RuntimeControl) (CheckSummary, error) {
	catalog, err := s.store.Read()
	if err != nil {
		return CheckSummary{}, err
	}
	source, endpoint, ok := catalog.SelectedEndpoint()
	if !ok {
		return CheckSummary{}, errors.New("no endpoint selected; run luch list SOURCE and luch use SOURCE NUMBER")
	}
	candidate := probeCandidate{source: source.Name, endpoint: endpoint}
	for index, current := range source.Endpoints {
		if current.ID == endpoint.ID {
			candidate.number = index + 1
			break
		}
	}
	return s.check(ctx, control, []probeCandidate{candidate})
}

func (s *Service) CheckSource(ctx context.Context, sourceName string, control RuntimeControl) (CheckSummary, error) {
	catalog, err := s.store.Read()
	if err != nil {
		return CheckSummary{}, err
	}
	source, ok := catalog.Source(sourceName)
	if !ok {
		return CheckSummary{}, fmt.Errorf("source %q not found", sourceName)
	}
	if len(source.Endpoints) == 0 {
		return CheckSummary{}, fmt.Errorf("source %q has no endpoints", sourceName)
	}
	candidates := make([]probeCandidate, 0, len(source.Endpoints))
	for index, endpoint := range source.Endpoints {
		candidates = append(candidates, probeCandidate{source: sourceName, number: index + 1, endpoint: endpoint})
	}
	return s.check(ctx, control, candidates)
}

func (s *Service) CheckEndpoint(ctx context.Context, sourceName string, number int, control RuntimeControl) (CheckSummary, error) {
	catalog, err := s.store.Read()
	if err != nil {
		return CheckSummary{}, err
	}
	source, ok := catalog.Source(sourceName)
	if !ok {
		return CheckSummary{}, fmt.Errorf("source %q not found", sourceName)
	}
	if number < 1 || number > len(source.Endpoints) {
		return CheckSummary{}, fmt.Errorf("source %q has no endpoint %d", sourceName, number)
	}
	return s.check(ctx, control, []probeCandidate{{
		source: sourceName, number: number, endpoint: source.Endpoints[number-1],
	}})
}

func (s *Service) check(ctx context.Context, control RuntimeControl, candidates []probeCandidate) (CheckSummary, error) {
	if s.prober == nil {
		return CheckSummary{}, errors.New("server checker is not configured")
	}
	var active *ActiveRuntime
	if control != nil {
		var err error
		active, err = control.Active()
		if err != nil {
			return CheckSummary{}, fmt.Errorf("inspect running Luch before check: %w", err)
		}
		if active != nil {
			if !active.Mode.Valid() {
				return CheckSummary{}, errors.New("running Luch reported an invalid runtime mode")
			}
			if active.Mode == RuntimeModeTUN {
				return CheckSummary{}, errors.New("luch check is unavailable while TUN mode is active; stop Luch and retry")
			}
		}
	}
	guard, err := s.prober.AcquireCheckGuard()
	if err != nil {
		return CheckSummary{}, fmt.Errorf("guard check against TUN mode: %w", err)
	}
	if guard == nil {
		return CheckSummary{}, errors.New("server checker returned no runtime guard")
	}
	defer guard.Close()
	settings, err := s.Settings()
	if err != nil {
		return CheckSummary{}, err
	}
	target, err := url.Parse(settings.CheckURL)
	if err != nil || target.Hostname() == "" {
		return CheckSummary{}, errors.New("configured check URL has no target host")
	}

	results := make([]ProbeResult, len(candidates))
	jobs := make(chan int)
	workers := min(checkWorkerLimit, len(candidates))
	var group sync.WaitGroup
	group.Add(workers)
	for range workers {
		go func() {
			defer group.Done()
			for index := range jobs {
				candidate := candidates[index]
				probeCtx, cancel := context.WithTimeout(ctx, checkProbeTimeout)
				measurement, probeErr := s.prober.Probe(probeCtx, ProbeRequest{
					Endpoint: candidate.endpoint, XrayPath: settings.XrayPath, TargetURL: settings.CheckURL,
				})
				cancel()
				result := ProbeResult{
					Source: candidate.source, Number: candidate.number, Name: candidate.endpoint.Name,
				}
				if probeErr == nil {
					result.Status = ProbeStatusReady
					result.Latency = measurement.Latency
				} else {
					result.Status = ProbeStatusFailed
					result.Failure = probeFailure(probeCtx, ctx, probeErr)
				}
				results[index] = result
			}
		}()
	}
	for index := range candidates {
		jobs <- index
	}
	close(jobs)
	group.Wait()

	sort.SliceStable(results, func(left, right int) bool {
		leftReady := results[left].Status == ProbeStatusReady
		rightReady := results[right].Status == ProbeStatusReady
		if leftReady != rightReady {
			return leftReady
		}
		if leftReady && results[left].Latency != results[right].Latency {
			return results[left].Latency < results[right].Latency
		}
		if results[left].Source != results[right].Source {
			return results[left].Source < results[right].Source
		}
		return results[left].Number < results[right].Number
	})
	summary := CheckSummary{TargetHost: target.Hostname(), Results: results}
	for _, result := range results {
		if result.Status == ProbeStatusReady {
			summary.Succeeded++
		} else {
			summary.Failed++
		}
	}
	if summary.Failed > 0 {
		return summary, &CheckFailedError{Failed: summary.Failed, Total: len(results)}
	}
	return summary, nil
}

func probeFailure(probeCtx, parent context.Context, err error) ProbeFailure {
	if errors.Is(parent.Err(), context.Canceled) {
		return ProbeFailureCanceled
	}
	if errors.Is(probeCtx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return ProbeFailureTimeout
	}
	if errors.Is(err, context.Canceled) {
		return ProbeFailureCanceled
	}
	var probeError *ProbeError
	if errors.As(err, &probeError) && probeError.Failure != "" {
		return probeError.Failure
	}
	return ProbeFailureXray
}
