package storage

import (
	"bytes"
	"encoding/json"
	"errors"

	"luch/internal/domain"
)

func (r *RoutingConfig) Validate() error {
	switch r.Version {
	case 1:
		if !r.Mode.ActionValid() || r.RoutingPolicy != nil || r.Profile != "" || r.Profiles != nil {
			return errors.New("config routing version 1 requires mode direct or proxy without rules/default")
		}
	case 2:
		if !r.Mode.Valid() || r.RoutingPolicy == nil || r.Profile != "" || r.Profiles != nil {
			return errors.New("config routing version 2 requires mode, default and rules")
		}
		if _, err := r.RoutingPolicy.Normalize(); err != nil {
			return err
		}
	case 3:
		return r.validateProfiles()
	case fileRoutingVersion:
		if !r.Mode.ActionValid() || !domain.ValidName(r.Profile) || r.RoutingPolicy != nil || r.Profiles != nil {
			return errors.New("routing version 4 requires mode direct|proxy and profile, without inline rules/profiles")
		}
	default:
		return errors.New("config routing requires version 1, 2, 3 or 4")
	}
	return nil
}

func (r *RoutingConfig) UnmarshalJSON(data []byte) error {
	// Nested duplicate keys and null fields must not silently change policy meaning.
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := routingJSONValue(decoder); err != nil {
		return err
	}
	type plain RoutingConfig
	var value plain
	decoder = json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return errors.New("decode routing: invalid object, field or value type")
	}
	*r = RoutingConfig(value)
	return r.Validate()
}

func routingJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil || token == nil {
		return errors.New("decode routing: invalid JSON or null field")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	if delim != '{' && delim != '[' {
		return errors.New("decode routing: invalid structure")
	}
	keys := map[string]bool{}
	for decoder.More() {
		if delim == '{' {
			key, err := decoder.Token()
			if err != nil {
				return errors.New("decode routing: invalid key")
			}
			name, ok := key.(string)
			if !ok || keys[name] {
				return errors.New("decode routing: duplicate or invalid field")
			}
			keys[name] = true
		}
		if err := routingJSONValue(decoder); err != nil {
			return err
		}
	}
	if _, err := decoder.Token(); err != nil {
		return errors.New("decode routing: invalid structure")
	}
	return nil
}
