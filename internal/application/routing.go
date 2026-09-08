package application

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"luch/internal/domain"
)

type RouteControl interface {
	Active() (*ActiveRuntime, error)
	AcquireRouteGuard() (CheckGuard, error)
	ApplyRoute(string) (*ActiveRuntime, error)
}

type RouteResult struct {
	Saved     bool
	Running   bool
	Unchanged bool
	Active    *ActiveRuntime
}

func (s *Service) targetWithSettings(ctx context.Context, settings Settings) (RuntimeTarget, error) {
	settings.Route = settings.Route.Effective()
	if !settings.Route.Valid() {
		return RuntimeTarget{}, errors.New("unsupported route mode")
	}
	policy, err := settings.Policy.Normalize()
	if err != nil {
		return RuntimeTarget{}, err
	}
	settings.Policy = policy
	if settings.Route == domain.RouteRules && policy == nil {
		return RuntimeTarget{}, errors.New("rules routing requires a complete version-2 policy in config.json")
	}
	catalog, err := s.checkCatalog(ctx)
	if err != nil {
		return RuntimeTarget{}, err
	}
	target := RuntimeTarget{Settings: settings}
	if source, endpoint, ok := catalog.SelectedEndpoint(); ok {
		target.Selection = Selection{Source: source.Name, Name: endpoint.Name, EndpointID: endpoint.ID}
		target.Endpoint = endpoint
	} else if settings.NeedsProxy() {
		return RuntimeTarget{}, errors.New("no endpoint selected; run luch list SOURCE and luch use SOURCE NUMBER")
	}
	return target, nil
}

func (s Settings) NeedsProxy() bool {
	return s.Route.Effective() == domain.RouteProxy || s.Route == domain.RouteRules && s.Policy.UsesAction(domain.RouteProxy)
}

func (s Settings) MatchesActiveRoute(active *ActiveRuntime) bool {
	return active != nil && !active.LegacyRouting && s.Route.Effective() == active.Route.Effective() &&
		(s.Route != domain.RouteRules || s.Policy.Fingerprint() == active.PolicyFingerprint)
}

// Fingerprint is a private consistency token, never a credential or auth token.
func (t RuntimeTarget) Fingerprint() string {
	t.Settings.Route = t.Settings.Route.Effective()
	data, _ := json.Marshal(t) // This value contains only concrete JSON-safe fields.
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

func (t RuntimeTarget) EqualEffective(other RuntimeTarget) bool {
	if t.Settings.Port != other.Settings.Port || t.Settings.XrayPath != other.Settings.XrayPath ||
		t.Settings.Route.Effective() != other.Settings.Route.Effective() {
		return false
	}
	if t.Settings.Route == domain.RouteRules && t.Settings.Policy.Fingerprint() != other.Settings.Policy.Fingerprint() {
		return false
	}
	if !t.Settings.NeedsProxy() {
		return true
	}
	return t.Selection.Source == other.Selection.Source && t.Selection.EndpointID == other.Selection.EndpointID &&
		t.Endpoint.Link == other.Endpoint.Link
}

func (t RuntimeTarget) ValidateTUN() error {
	if t.Settings.Route.Effective() != domain.RouteProxy {
		return errors.New("TUN requires proxy routing; stop TUN before changing route, then use luch route proxy before starting TUN")
	}
	return nil
}

func routeMutationAllowed(active *ActiveRuntime) error {
	if active == nil {
		return nil
	}
	if active.LegacyRouting {
		return errors.New("running Luch uses an older control protocol; explicitly stop it and start the new binary before changing route")
	}
	if active.Mode != RuntimeModeNormal {
		return errors.New("route changes require normal mode; stop TUN first")
	}
	return nil
}

func (s *Service) SetRoute(mode domain.RouteMode, control RouteControl) (result RouteResult, err error) {
	if !mode.Valid() {
		return result, errors.New("route must be direct, proxy or rules")
	}
	if control == nil {
		return result, errors.New("route runtime control is not configured")
	}
	active, err := control.Active()
	if err != nil {
		return result, err
	}
	if err := routeMutationAllowed(active); err != nil {
		return result, err
	}
	guard, err := control.AcquireRouteGuard()
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, guard.Close()) }()
	active, err = control.Active()
	if err != nil {
		return result, err
	}
	if err := routeMutationAllowed(active); err != nil {
		return result, err
	}
	result.Running = active != nil
	result.Active = active
	var candidate RuntimeTarget
	if s.settings == nil {
		return result, errors.New("runtime settings are not configured")
	}
	_, err = s.settings.UpdateRouting(mode, func(settings Settings) error {
		var err error
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		candidate, err = s.targetWithSettings(ctx, settings)
		return err
	})
	if err != nil {
		return result, err
	}
	result.Saved = true
	if active == nil {
		return result, nil
	}
	applied, err := control.ApplyRoute(candidate.Fingerprint())
	result.Active = applied
	if err != nil {
		return result, fmt.Errorf("route saved but apply failed; retry luch route %s or luch reload: %w", mode, err)
	}
	if applied == nil {
		return result, errors.New("route saved but manager returned no active runtime")
	}
	result.Unchanged = active.StartedAt == applied.StartedAt
	return result, nil
}
