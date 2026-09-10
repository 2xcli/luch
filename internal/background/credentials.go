package background

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"

	"luch/internal/domain"
)

type sshCredential struct {
	EndpointID string           `json:"endpoint_id"`
	Secret     domain.SSHSecret `json:"secret"`
}

func (c *Controller) credential() *sshCredential {
	id, secret := c.service.SelectedSSHSecret()
	if id == "" || secret.Password == "" && secret.Passphrase == "" {
		return nil
	}
	return &sshCredential{EndpointID: id, Secret: secret}
}

func validateCredential(value *sshCredential) error {
	if value == nil {
		return nil
	}
	id, err := hex.DecodeString(value.EndpointID)
	if err != nil || len(id) != 16 || hex.EncodeToString(id) != value.EndpointID || len(value.Secret.Password) > 1024 || len(value.Secret.Passphrase) > 1024 {
		return errors.New("invalid SSH credential handoff")
	}
	return nil
}

// ImportCredentials reads the private inherited pipe, never stdin or argv.
func (c *Controller) ImportCredentials(reader io.Reader) error {
	var value *sshCredential
	if err := decodeControl(reader, &value); err != nil {
		return errors.New("invalid SSH startup credential frame")
	}
	if err := validateCredential(value); err != nil {
		return err
	}
	if value == nil {
		return nil
	}
	endpoints, err := c.service.InputEndpoints("", 0)
	if err != nil || len(endpoints) != 1 || endpoints[0].ID != value.EndpointID || endpoints[0].SSH == nil {
		return errors.New("selected SSH server changed before startup")
	}
	return c.service.SetSSHSecret(value.EndpointID, value.Secret)
}

func (c *Controller) credentialBytes() ([]byte, error) {
	data, err := json.Marshal(c.credential())
	if err != nil {
		return nil, err
	}
	if len(data)+1 > maxControlMessage {
		return nil, errors.New("SSH startup credential frame exceeds 4 KiB")
	}
	return append(data, '\n'), nil
}

func (m *manager) acceptCredential(value *sshCredential) (func(), error) {
	if value == nil {
		return func() {}, nil
	}
	endpoints, err := m.service.InputEndpoints("", 0)
	if err != nil || len(endpoints) != 1 || endpoints[0].ID != value.EndpointID || endpoints[0].SSH == nil {
		return nil, errors.New("selected SSH server changed before credential handoff")
	}
	previous := endpoints[0].SSH.Secret
	if err := m.service.SetSSHSecret(value.EndpointID, value.Secret); err != nil {
		return nil, err
	}
	return func() { _ = m.service.SetSSHSecret(value.EndpointID, previous) }, nil
}
