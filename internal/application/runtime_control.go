package application

import "time"

// ActiveRuntime is the safe, credential-free snapshot exposed by the private
// local control protocol.
type ActiveRuntime struct {
	Source     string    `json:"source"`
	Server     string    `json:"server"`
	EndpointID string    `json:"endpoint_id"`
	Port       int       `json:"port"`
	XrayPath   string    `json:"xray_path"`
	StartedAt  time.Time `json:"started_at"`
}

type RuntimeControl interface {
	RunForeground() error
	Start() (ActiveRuntime, error)
	Stop() error
	Reload() (ActiveRuntime, error)
	Active() (*ActiveRuntime, error)
	Logs() (string, error)
}
