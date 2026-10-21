package application

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"luch/internal/domain"
)

const loopbackHost = "127.0.0.1"

type CatalogStore interface {
	Read() (domain.Catalog, error)
	Update(func(*domain.Catalog) error) error
}

type SettingsStore interface {
	RuntimeSettings() (Settings, error)
	SetPort(port int) error
	UpdateRouting(domain.RouteMode, func(Settings) error) (Settings, error)
}

type EndpointParser interface {
	Parse(name, raw string) (domain.Endpoint, error)
}

type EndpointParserFunc func(name, raw string) (domain.Endpoint, error)

func (parse EndpointParserFunc) Parse(name, raw string) (domain.Endpoint, error) {
	return parse(name, raw)
}

type SubscriptionSnapshot struct {
	Endpoints []domain.Endpoint
	Skipped   int
}

type SubscriptionLoader interface {
	Load(context.Context, string) (SubscriptionSnapshot, error)
}

type Runtime interface {
	RunTarget(RuntimeTarget) error
}

type EndpointProber interface {
	AcquireCheckGuard() (CheckGuard, error)
	PrepareCheck(context.Context, []ProbeRequest) (CheckBatch, error)
}

type SourceSummary struct {
	Name          string
	Kind          domain.SourceKind
	EndpointCount int
	Selected      string
}

type EndpointSummary struct {
	Number   int
	Selected bool
	Name     string
	Protocol domain.Protocol
	Address  string
}

type Selection struct {
	Source     string
	Name       string
	EndpointID string
}

type UseResult struct {
	Selection       Selection
	RuntimeObserved bool
	ManagerRunning  bool
	Applied         bool
	Active          *ActiveRuntime
}

type Settings struct {
	Port     int
	XrayPath string
	CheckURL string
	Route    domain.RouteMode
	Policy   *domain.RoutingPolicy
	Profile  string
}

type RuntimeTarget struct {
	ProxyBridge string `json:"-"`
	Selection   Selection
	Endpoint    domain.Endpoint
	Settings    Settings
}

type Status struct {
	ProxyAddress string
	XrayPath     string
	Selected     *Selection
	Route        domain.RouteMode
	Policy       *domain.RoutingPolicy
	Profile      string
}

type SubscriptionResult struct {
	Name      string
	Endpoints int
	Skipped   int
}

type Service struct {
	secretMu      sync.Mutex
	secrets       map[string]domain.SSHSecret
	store         CatalogStore
	parser        EndpointParser
	subscriptions SubscriptionLoader
	runtime       Runtime
	prober        EndpointProber
	settings      SettingsStore
}

func NewService(
	store CatalogStore,
	parser EndpointParser,
	subscriptions SubscriptionLoader,
	runtime Runtime,
	prober EndpointProber,
	settings SettingsStore,
) *Service {
	return &Service{
		store: store, parser: parser, subscriptions: subscriptions, runtime: runtime,
		prober: prober, settings: settings,
	}
}

func (s *Service) AddManual(name, link string) (domain.Endpoint, error) {
	if s.parser == nil {
		return domain.Endpoint{}, errors.New("endpoint parser is not configured")
	}
	endpoint, err := s.parser.Parse(name, link)
	if err != nil {
		return domain.Endpoint{}, err
	}
	if err := s.store.Update(func(catalog *domain.Catalog) error {
		return catalog.AddManual(endpoint)
	}); err != nil {
		return domain.Endpoint{}, err
	}
	return endpoint, nil
}

func (s *Service) ListSources() ([]SourceSummary, error) {
	catalog, err := s.store.Read()
	if err != nil {
		return nil, err
	}
	selectedNames := map[string]string{}
	if source, endpoint, ok := catalog.SelectedEndpoint(); ok {
		selectedNames[source.Name] = endpoint.Name
	}
	result := make([]SourceSummary, 0, len(catalog.Sources))
	for _, source := range catalog.Sources {
		result = append(result, SourceSummary{
			Name: source.Name, Kind: source.Kind, EndpointCount: len(source.Endpoints), Selected: selectedNames[source.Name],
		})
	}
	return result, nil
}

func (s *Service) ListEndpoints(sourceName string) ([]EndpointSummary, error) {
	catalog, err := s.store.Read()
	if err != nil {
		return nil, err
	}
	source, ok := catalog.Source(sourceName)
	if !ok {
		return nil, fmt.Errorf("source %q not found", sourceName)
	}
	result := make([]EndpointSummary, 0, len(source.Endpoints))
	for index, endpoint := range source.Endpoints {
		selected := catalog.Selected != nil && catalog.Selected.Source == source.Name && catalog.Selected.EndpointID == endpoint.ID
		result = append(result, EndpointSummary{
			Number: index + 1, Selected: selected, Name: endpoint.Name, Protocol: endpoint.Protocol, Address: endpoint.Address,
		})
	}
	return result, nil
}

func (s *Service) Use(sourceName string, number int) (Selection, error) {
	var selected domain.Endpoint
	if err := s.store.Update(func(catalog *domain.Catalog) error {
		endpoint, err := catalog.Select(sourceName, number)
		if err != nil {
			return err
		}
		selected = endpoint
		return nil
	}); err != nil {
		return Selection{}, err
	}
	return Selection{Source: sourceName, Name: selected.Name, EndpointID: selected.ID}, nil
}

// UseAndApply stores the desired stable selection first. A stopped runtime is
// never started; an active manager receives an expected-ID guarded apply.
func (s *Service) UseAndApply(sourceName string, number int, control RuntimeControl) (UseResult, error) {
	return s.UseAndPrepare(sourceName, number, control, nil)
}

func (s *Service) UseAndPrepare(sourceName string, number int, control RuntimeControl, prepare func(RuntimeMode) error) (UseResult, error) {
	selected, err := s.Use(sourceName, number)
	if err != nil {
		return UseResult{}, err
	}
	result := UseResult{Selection: selected}
	if control == nil {
		return result, nil
	}
	active, err := control.Active()
	if err != nil {
		return result, fmt.Errorf("inspect running Luch after selection: %w", err)
	}
	result.RuntimeObserved = true
	if active == nil {
		return result, nil
	}
	result.ManagerRunning = true
	if active.LegacyRouting {
		result.Active = active
		return result, errors.New("selection saved; running Luch uses an older control protocol; explicitly stop it and start the new binary before applying")
	}
	if prepare != nil {
		if err := prepare(active.Mode); err != nil {
			result.Active = active
			return result, err
		}
	}
	applied, err := control.ApplySelection(selected.EndpointID)
	result.Active = applied
	if err != nil {
		return result, err
	}
	if applied == nil {
		return result, errors.New("running Luch returned no active runtime after selection apply")
	}
	result.Applied = true
	return result, nil
}

func (s *Service) Status() (Status, error) {
	settings, settingsErr := s.Settings()
	var profileErr *ProfileError
	if settingsErr != nil && !errors.As(settingsErr, &profileErr) {
		return Status{}, settingsErr
	}
	catalog, err := s.store.Read()
	if err != nil {
		return Status{}, err
	}
	result := Status{ProxyAddress: address(settings.Port), XrayPath: settings.XrayPath, Route: settings.GlobalMode(), Policy: settings.Policy, Profile: settings.Profile}
	if source, endpoint, ok := catalog.SelectedEndpoint(); ok {
		selected := Selection{Source: source.Name, Name: endpoint.Name, EndpointID: endpoint.ID}
		result.Selected = &selected
	}
	return result, settingsErr
}

func (s *Service) Settings() (Settings, error) {
	if s.settings == nil {
		return Settings{}, errors.New("runtime settings are not configured")
	}
	return s.settings.RuntimeSettings()
}

func (s *Service) SetPort(port int) error {
	if s.settings == nil {
		return errors.New("runtime settings are not configured")
	}
	return s.settings.SetPort(port)
}

func (s *Service) RuntimeTarget() (RuntimeTarget, error) {
	return s.RuntimeTargetContext(context.Background())
}

func (s *Service) RuntimeTargetContext(ctx context.Context) (RuntimeTarget, error) {
	return s.RuntimeTargetForMode(ctx, RuntimeModeNormal)
}

// SettingsForMode resolves only settings used by the requested capture mode.
// TUN has one proxy exit; saved normal routing remains dormant and unmodified.
func (s *Service) SettingsForMode(mode RuntimeMode) (Settings, error) {
	if !mode.Valid() {
		return Settings{}, errors.New("unsupported runtime mode")
	}
	if mode == RuntimeModeNormal {
		return s.Settings()
	}
	settings, err := s.BaseSettings()
	if err != nil {
		return Settings{}, err
	}
	settings.Route, settings.Profile, settings.Policy = domain.RouteProxy, "", nil
	return settings, nil
}

func (s *Service) RuntimeTargetForMode(ctx context.Context, mode RuntimeMode) (RuntimeTarget, error) {
	settings, err := s.SettingsForMode(mode)
	if err != nil {
		return RuntimeTarget{}, err
	}
	target, err := s.targetWithSettings(ctx, settings)
	if err == nil && mode == RuntimeModeTUN {
		err = target.ValidateTUN()
	}
	return target, err
}

func (s *Service) RuntimeTargetExpected(expectedEndpointID string, modes ...RuntimeMode) (RuntimeTarget, error) {
	mode := RuntimeModeNormal
	if len(modes) > 0 {
		mode = modes[0]
	}
	target, err := s.RuntimeTargetForMode(context.Background(), mode)
	if err != nil {
		return RuntimeTarget{}, err
	}
	if expectedEndpointID == "" || target.Selection.EndpointID != expectedEndpointID {
		return RuntimeTarget{}, errors.New("selected server changed before runtime apply; retry luch use")
	}
	return target, nil
}

func (s *Service) Run(beforeStart func(Selection) error) error {
	if s.runtime == nil {
		return errors.New("Xray runtime is not configured")
	}
	target, err := s.RuntimeTarget()
	if err != nil {
		return err
	}
	if beforeStart != nil {
		if err := beforeStart(target.Selection); err != nil {
			return err
		}
	}
	return s.runtime.RunTarget(target)
}

func (s *Service) RequireManual(name string) error {
	catalog, err := s.store.Read()
	if err != nil {
		return err
	}
	manual, ok := catalog.Source(domain.ManualSource)
	if !ok {
		return errors.New("manual source is missing")
	}
	for _, endpoint := range manual.Endpoints {
		if endpoint.Name == name {
			return nil
		}
	}
	return fmt.Errorf("manual endpoint %q not found", name)
}

func (s *Service) RemoveManual(name string) error {
	return s.store.Update(func(catalog *domain.Catalog) error {
		return catalog.RemoveManual(name)
	})
}

func (s *Service) CanAddSubscription(name string) error {
	catalog, err := s.store.Read()
	if err != nil {
		return err
	}
	if _, exists := catalog.Source(name); exists {
		return fmt.Errorf("source %q already exists", name)
	}
	return nil
}

func (s *Service) AddSubscription(ctx context.Context, name, rawURL string) (SubscriptionResult, error) {
	if s.subscriptions == nil {
		return SubscriptionResult{}, errors.New("subscription loader is not configured")
	}
	result, err := s.subscriptions.Load(ctx, rawURL)
	if err != nil {
		return SubscriptionResult{}, err
	}
	source := domain.Source{
		Name: name, Kind: domain.SourceSubscription, SubscriptionURL: rawURL, Endpoints: result.Endpoints,
	}
	if err := s.store.Update(func(catalog *domain.Catalog) error {
		return catalog.AddSource(source)
	}); err != nil {
		return SubscriptionResult{}, err
	}
	return SubscriptionResult{Name: name, Endpoints: len(result.Endpoints), Skipped: result.Skipped}, nil
}

func (s *Service) UpdateSubscription(ctx context.Context, name string) (SubscriptionResult, error) {
	if s.subscriptions == nil {
		return SubscriptionResult{}, errors.New("subscription loader is not configured")
	}
	catalog, err := s.store.Read()
	if err != nil {
		return SubscriptionResult{}, err
	}
	current, err := subscriptionSource(catalog, name)
	if err != nil {
		return SubscriptionResult{}, err
	}
	result, err := s.subscriptions.Load(ctx, current.SubscriptionURL)
	if err != nil {
		return SubscriptionResult{}, err
	}
	replacement := domain.Source{
		Name: name, Kind: domain.SourceSubscription, SubscriptionURL: current.SubscriptionURL, Endpoints: result.Endpoints,
	}
	if err := s.store.Update(func(catalog *domain.Catalog) error {
		latest, err := subscriptionSource(*catalog, name)
		if err != nil || latest.SubscriptionURL != current.SubscriptionURL {
			return fmt.Errorf("source %q changed while updating; retry", name)
		}
		return catalog.ReplaceSource(replacement)
	}); err != nil {
		return SubscriptionResult{}, err
	}
	return SubscriptionResult{Name: name, Endpoints: len(result.Endpoints), Skipped: result.Skipped}, nil
}

func (s *Service) RequireSubscription(name string) error {
	catalog, err := s.store.Read()
	if err != nil {
		return err
	}
	_, err = subscriptionSource(catalog, name)
	return err
}

func (s *Service) RemoveSubscription(name string) error {
	return s.store.Update(func(catalog *domain.Catalog) error {
		return catalog.RemoveSource(name)
	})
}

func address(port int) string {
	return fmt.Sprintf("%s:%d", loopbackHost, port)
}

func subscriptionSource(catalog domain.Catalog, name string) (domain.Source, error) {
	source, ok := catalog.Source(name)
	if !ok {
		return domain.Source{}, fmt.Errorf("source %q not found", name)
	}
	if source.Kind != domain.SourceSubscription {
		return domain.Source{}, fmt.Errorf("source %q is not a subscription", name)
	}
	return source, nil
}
