package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const ManualSource = "manual"

var namePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

type Protocol string

const ProtocolVLESS Protocol = "vless"
const ProtocolSSH Protocol = "ssh"

type SourceKind string

const (
	SourceManual       SourceKind = "manual"
	SourceSubscription SourceKind = "subscription"
)

type Endpoint struct {
	ID       string
	Name     string
	Protocol Protocol
	Address  string
	Link     string
	SSH      *SSHConfig
}

type Source struct {
	Name            string
	Kind            SourceKind
	SubscriptionURL string
	Endpoints       []Endpoint
}

type Selection struct {
	Source     string
	EndpointID string
}

type Catalog struct {
	Sources  []Source
	Selected *Selection
}

func NewCatalog() Catalog {
	return Catalog{Sources: []Source{{Name: ManualSource, Kind: SourceManual, Endpoints: []Endpoint{}}}}
}

func ValidName(name string) bool {
	return namePattern.MatchString(name)
}

func ValidEndpointName(name string) bool {
	if name == "" || name != strings.TrimSpace(name) || utf8.RuneCountInString(name) > 128 {
		return false
	}
	for _, value := range name {
		if unicode.IsControl(value) {
			return false
		}
	}
	return true
}

func (c *Catalog) AddManual(endpoint Endpoint) error {
	if !ValidName(endpoint.Name) {
		return errors.New("name must contain 1-32 ASCII letters, digits, '_' or '-'")
	}
	if err := validateEndpoint(endpoint); err != nil {
		return err
	}

	source, ok := c.sourcePointer(ManualSource)
	if !ok {
		return errors.New("manual source is missing")
	}
	for _, existing := range source.Endpoints {
		if existing.Name == endpoint.Name {
			return fmt.Errorf("endpoint %q already exists", endpoint.Name)
		}
		if existing.ID == endpoint.ID {
			return errors.New("this endpoint is already stored in manual")
		}
	}
	source.Endpoints = append(source.Endpoints, endpoint)
	return nil
}

func (c *Catalog) AddSource(source Source) error {
	if err := validateSubscriptionSource(source); err != nil {
		return err
	}
	if _, ok := c.Source(source.Name); ok {
		return fmt.Errorf("source %q already exists", source.Name)
	}
	c.Sources = append(c.Sources, source)
	return nil
}

func (c *Catalog) ReplaceSource(source Source) error {
	if err := validateSubscriptionSource(source); err != nil {
		return err
	}
	for index := range c.Sources {
		if c.Sources[index].Name != source.Name {
			continue
		}
		if c.Sources[index].Kind != SourceSubscription {
			return fmt.Errorf("source %q is not a subscription", source.Name)
		}
		c.Sources[index] = source
		if c.Selected != nil && c.Selected.Source == source.Name {
			selectedStillExists := false
			for _, endpoint := range source.Endpoints {
				if endpoint.ID == c.Selected.EndpointID {
					selectedStillExists = true
					break
				}
			}
			if !selectedStillExists {
				c.Selected = nil
			}
		}
		return nil
	}
	return fmt.Errorf("source %q not found", source.Name)
}

func (c *Catalog) RemoveSource(name string) error {
	if name == ManualSource {
		return errors.New("manual is a reserved source")
	}
	for index, source := range c.Sources {
		if source.Name != name {
			continue
		}
		if source.Kind != SourceSubscription {
			return fmt.Errorf("source %q is not a subscription", name)
		}
		c.Sources = append(c.Sources[:index], c.Sources[index+1:]...)
		if c.Selected != nil && c.Selected.Source == name {
			c.Selected = nil
		}
		return nil
	}
	return fmt.Errorf("source %q not found", name)
}

func validateSubscriptionSource(source Source) error {
	if !ValidName(source.Name) || source.Name == ManualSource {
		return errors.New("invalid or reserved source name")
	}
	if source.Kind != SourceSubscription {
		return errors.New("additional sources must be subscriptions")
	}
	if source.SubscriptionURL == "" || source.SubscriptionURL != strings.TrimSpace(source.SubscriptionURL) {
		return errors.New("subscription URL is missing")
	}
	endpointIDs := make(map[string]struct{}, len(source.Endpoints))
	for _, endpoint := range source.Endpoints {
		if err := validateEndpoint(endpoint); err != nil {
			return fmt.Errorf("source %q: %w", source.Name, err)
		}
		if _, exists := endpointIDs[endpoint.ID]; exists {
			return fmt.Errorf("source %q has duplicate endpoint identity", source.Name)
		}
		endpointIDs[endpoint.ID] = struct{}{}
	}
	return nil
}

func (c Catalog) Source(name string) (Source, bool) {
	for _, source := range c.Sources {
		if source.Name == name {
			return source, true
		}
	}
	return Source{}, false
}

func (c *Catalog) Select(sourceName string, number int) (Endpoint, error) {
	source, ok := c.Source(sourceName)
	if !ok {
		return Endpoint{}, fmt.Errorf("source %q not found", sourceName)
	}
	if number < 1 || number > len(source.Endpoints) {
		return Endpoint{}, fmt.Errorf("source %q has no endpoint %d", sourceName, number)
	}
	endpoint := source.Endpoints[number-1]
	c.Selected = &Selection{Source: sourceName, EndpointID: endpoint.ID}
	return endpoint, nil
}

func (c Catalog) SelectedEndpoint() (Source, Endpoint, bool) {
	if c.Selected == nil {
		return Source{}, Endpoint{}, false
	}
	source, ok := c.Source(c.Selected.Source)
	if !ok {
		return Source{}, Endpoint{}, false
	}
	for _, endpoint := range source.Endpoints {
		if endpoint.ID == c.Selected.EndpointID {
			return source, endpoint, true
		}
	}
	return Source{}, Endpoint{}, false
}

func (c *Catalog) RemoveManual(name string) error {
	source, ok := c.sourcePointer(ManualSource)
	if !ok {
		return errors.New("manual source is missing")
	}
	for index, endpoint := range source.Endpoints {
		if endpoint.Name != name {
			continue
		}
		source.Endpoints = append(source.Endpoints[:index], source.Endpoints[index+1:]...)
		if c.Selected != nil && c.Selected.Source == ManualSource && c.Selected.EndpointID == endpoint.ID {
			c.Selected = nil
		}
		return nil
	}
	return fmt.Errorf("manual endpoint %q not found", name)
}

func (c Catalog) Validate() error {
	if len(c.Sources) == 0 {
		return errors.New("catalog has no manual source")
	}

	sourceNames := make(map[string]struct{}, len(c.Sources))
	manualCount := 0
	for _, source := range c.Sources {
		if !ValidName(source.Name) {
			return fmt.Errorf("invalid source name %q", source.Name)
		}
		if _, exists := sourceNames[source.Name]; exists {
			return fmt.Errorf("duplicate source %q", source.Name)
		}
		sourceNames[source.Name] = struct{}{}

		switch source.Kind {
		case SourceManual:
			if source.Name != ManualSource {
				return errors.New("manual source must be named manual")
			}
			if source.SubscriptionURL != "" {
				return errors.New("manual source must not have a subscription URL")
			}
			manualCount++
		case SourceSubscription:
			if source.Name == ManualSource {
				return errors.New("manual is a reserved source name")
			}
			if source.SubscriptionURL == "" || source.SubscriptionURL != strings.TrimSpace(source.SubscriptionURL) {
				return fmt.Errorf("source %q has no subscription URL", source.Name)
			}
		default:
			return fmt.Errorf("source %q has invalid kind", source.Name)
		}

		endpointIDs := make(map[string]struct{}, len(source.Endpoints))
		manualNames := make(map[string]struct{}, len(source.Endpoints))
		for _, endpoint := range source.Endpoints {
			if err := validateEndpoint(endpoint); err != nil {
				return fmt.Errorf("source %q: %w", source.Name, err)
			}
			if _, exists := endpointIDs[endpoint.ID]; exists {
				return fmt.Errorf("source %q has duplicate endpoint identity", source.Name)
			}
			endpointIDs[endpoint.ID] = struct{}{}
			if source.Kind == SourceManual {
				if !ValidName(endpoint.Name) {
					return fmt.Errorf("manual endpoint has invalid name %q", endpoint.Name)
				}
				if _, exists := manualNames[endpoint.Name]; exists {
					return fmt.Errorf("manual endpoint name %q is duplicated", endpoint.Name)
				}
				manualNames[endpoint.Name] = struct{}{}
			}
		}
	}
	if manualCount != 1 {
		return errors.New("catalog must have exactly one manual source")
	}

	if c.Selected != nil {
		if _, _, ok := c.SelectedEndpoint(); !ok {
			return errors.New("selected endpoint is missing")
		}
	}
	return nil
}

func (c *Catalog) sourcePointer(name string) (*Source, bool) {
	for index := range c.Sources {
		if c.Sources[index].Name == name {
			return &c.Sources[index], true
		}
	}
	return nil, false
}

func validateEndpoint(endpoint Endpoint) error {
	if endpoint.ID == "" {
		return errors.New("endpoint identity is empty")
	}
	if !ValidEndpointName(endpoint.Name) {
		return errors.New("endpoint name must contain 1-128 printable characters")
	}
	if endpoint.Protocol == "" {
		return errors.New("endpoint protocol is empty")
	}
	if endpoint.Address == "" {
		return errors.New("endpoint address is empty")
	}
	if endpoint.Protocol == ProtocolSSH {
		if endpoint.SSH == nil || endpoint.Link != "" {
			return errors.New("invalid SSH endpoint")
		}
		config, err := endpoint.SSH.Normalize()
		if err != nil {
			return err
		}
		if endpoint.Address != config.Address() {
			return errors.New("SSH endpoint address differs from connection data")
		}
		return nil
	}
	if endpoint.SSH != nil {
		return errors.New("SSH data on a non-SSH endpoint")
	}
	if endpoint.Link == "" {
		return errors.New("endpoint share link is empty")
	}
	return nil
}
