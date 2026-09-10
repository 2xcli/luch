package application

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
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
		target.Endpoint = s.withSSHSecret(endpoint)
	} else if settings.NeedsProxy() {
		return RuntimeTarget{}, errors.New("no endpoint selected; run luch list SOURCE and luch use SOURCE NUMBER")
	}
	return target, nil
}

func (s Settings) NeedsProxy() bool {
	if s.PolicyEnabled() {
		return s.Policy.UsesAction(domain.RouteProxy)
	}
	return s.GlobalMode() == domain.RouteProxy
}

// GlobalMode hides the version-2 compatibility spelling at the user boundary.
func (s Settings) GlobalMode() domain.RouteMode {
	if s.Route == domain.RouteRules {
		return domain.RouteProxy
	}
	return s.Route.Effective()
}

func (s Settings) PolicyEnabled() bool {
	return s.Route == domain.RouteRules || s.GlobalMode() == domain.RouteProxy && s.Profile != "" && s.Policy != nil
}

func (s Settings) MatchesActiveRoute(active *ActiveRuntime) bool {
	return active != nil && !active.LegacyRouting && s.GlobalMode() == active.Route.Effective() &&
		s.Profile == active.Profile && (!s.PolicyEnabled() || s.Policy.Fingerprint() == active.PolicyFingerprint)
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
		t.Settings.GlobalMode() != other.Settings.GlobalMode() {
		return false
	}
	if t.Settings.PolicyEnabled() != other.Settings.PolicyEnabled() || t.Settings.PolicyEnabled() && t.Settings.Policy.SemanticFingerprint() != other.Settings.Policy.SemanticFingerprint() {
		return false
	}
	if !t.Settings.NeedsProxy() {
		return true
	}
	return t.Selection.Source == other.Selection.Source && t.Selection.EndpointID == other.Selection.EndpointID &&
		t.Endpoint.Link == other.Endpoint.Link && reflect.DeepEqual(t.Endpoint.SSH, other.Endpoint.SSH)
}

func (t RuntimeTarget) ValidateTUN() error {
	if t.Endpoint.Protocol == domain.ProtocolSSH {
		return errors.New("TUN is not supported with SSH; use luch start without --tun")
	}
	if t.Settings.GlobalMode() != domain.RouteProxy || t.Settings.PolicyEnabled() && (len(t.Settings.Policy.Rules) != 0 || t.Settings.Policy.Default != domain.RouteProxy) {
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
	return s.changeRouting(control, func(validate func(Settings) error) (Settings, error) {
		return s.settings.UpdateRouting(mode, validate)
	})
}

func (s *Service) changeRouting(control RouteControl, update func(func(Settings) error) (Settings, error)) (result RouteResult, err error) {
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
	_, err = update(func(settings Settings) error {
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
		return result, fmt.Errorf("routing saved but apply failed; retry luch reload: %w", err)
	}
	if applied == nil {
		return result, errors.New("route saved but manager returned no active runtime")
	}
	result.Unchanged = active.StartedAt == applied.StartedAt
	return result, nil
}
