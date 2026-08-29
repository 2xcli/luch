package application

import (
	"context"
	"errors"
	"fmt"

	"luch/internal/domain"
)

const loopbackHost = "127.0.0.1"

type CatalogStore interface {
	Read() (domain.Catalog, error)
	Update(func(*domain.Catalog) error) error
}

type SettingsStore interface {
	RuntimeSettings() (port int, xrayPath string, err error)
	SetPort(port int) error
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
	Run(domain.Endpoint, int, string) error
	Check(domain.Endpoint, int, string) error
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
}

type RuntimeTarget struct {
	Selection Selection
	Endpoint  domain.Endpoint
	Settings  Settings
}

type selectedEndpoint struct {
	selection Selection
	endpoint  domain.Endpoint
}

type Status struct {
	ProxyAddress string
	XrayPath     string
	Selected     *Selection
}

type SubscriptionResult struct {
	Name      string
	Endpoints int
	Skipped   int
}

type CheckResult struct {
	Selection    Selection
	ProxyAddress string
	XrayPath     string
}

type Service struct {
	store         CatalogStore
	parser        EndpointParser
	subscriptions SubscriptionLoader
	runtime       Runtime
	settings      SettingsStore
}

func NewService(
	store CatalogStore,
	parser EndpointParser,
	subscriptions SubscriptionLoader,
	runtime Runtime,
	settings SettingsStore,
) *Service {
	return &Service{
		store: store, parser: parser, subscriptions: subscriptions, runtime: runtime,
		settings: settings,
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
	settings, err := s.Settings()
	if err != nil {
		return Status{}, err
	}
	catalog, err := s.store.Read()
	if err != nil {
		return Status{}, err
	}
	result := Status{ProxyAddress: address(settings.Port), XrayPath: settings.XrayPath}
	if source, endpoint, ok := catalog.SelectedEndpoint(); ok {
		selected := Selection{Source: source.Name, Name: endpoint.Name, EndpointID: endpoint.ID}
		result.Selected = &selected
	}
	return result, nil
}

func (s *Service) Settings() (Settings, error) {
	if s.settings == nil {
		return Settings{}, errors.New("runtime settings are not configured")
	}
	port, xrayPath, err := s.settings.RuntimeSettings()
	if err != nil {
		return Settings{}, err
	}
	return Settings{Port: port, XrayPath: xrayPath}, nil
}

func (s *Service) SetPort(port int) error {
	if s.settings == nil {
		return errors.New("runtime settings are not configured")
	}
	return s.settings.SetPort(port)
}

func (s *Service) RuntimeTarget() (RuntimeTarget, error) {
	selected, err := s.selected()
	if err != nil {
		return RuntimeTarget{}, err
	}
	settings, err := s.Settings()
	if err != nil {
		return RuntimeTarget{}, err
	}
	return RuntimeTarget{
		Selection: selected.selection,
		Endpoint:  selected.endpoint,
		Settings:  settings,
	}, nil
}

func (s *Service) RuntimeTargetExpected(expectedEndpointID string) (RuntimeTarget, error) {
	target, err := s.RuntimeTarget()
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
	return s.runtime.Run(target.Endpoint, target.Settings.Port, target.Settings.XrayPath)
}

func (s *Service) CheckSelected() (CheckResult, error) {
	selected, err := s.selected()
	if err != nil {
		return CheckResult{}, err
	}
	return s.check(selected)
}

func (s *Service) CheckEndpoint(sourceName string, number int) (CheckResult, error) {
	catalog, err := s.store.Read()
	if err != nil {
		return CheckResult{}, err
	}
	source, ok := catalog.Source(sourceName)
	if !ok {
		return CheckResult{}, fmt.Errorf("source %q not found", sourceName)
	}
	if number < 1 || number > len(source.Endpoints) {
		return CheckResult{}, fmt.Errorf("source %q has no endpoint %d", sourceName, number)
	}
	endpoint := source.Endpoints[number-1]
	return s.check(selectedEndpoint{
		selection: Selection{Source: sourceName, Name: endpoint.Name, EndpointID: endpoint.ID},
		endpoint:  endpoint,
	})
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

func (s *Service) selected() (selectedEndpoint, error) {
	catalog, err := s.store.Read()
	if err != nil {
		return selectedEndpoint{}, err
	}
	source, endpoint, ok := catalog.SelectedEndpoint()
	if !ok {
		return selectedEndpoint{}, errors.New("no endpoint selected; run luch list SOURCE and luch use SOURCE NUMBER")
	}
	return selectedEndpoint{
		selection: Selection{Source: source.Name, Name: endpoint.Name, EndpointID: endpoint.ID},
		endpoint:  endpoint,
	}, nil
}

func (s *Service) check(selected selectedEndpoint) (CheckResult, error) {
	if s.runtime == nil {
		return CheckResult{}, errors.New("Xray runtime is not configured")
	}
	settings, err := s.Settings()
	if err != nil {
		return CheckResult{}, err
	}
	if err := s.runtime.Check(selected.endpoint, settings.Port, settings.XrayPath); err != nil {
		return CheckResult{}, err
	}
	return CheckResult{Selection: selected.selection, ProxyAddress: address(settings.Port), XrayPath: settings.XrayPath}, nil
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
