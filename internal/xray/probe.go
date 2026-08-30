package xray

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"luch/internal/application"
	"luch/internal/runtimeguard"
)

const (
	probeReadinessTimeout = 3 * time.Second
	probeOperationTimeout = 15 * time.Second
	probeStopTimeout      = time.Second
	probeBodyLimit        = 64 << 10
	probeRedirectLimit    = 3
)

var (
	errUnsafeProbeURL     = errors.New("probe URL must be absolute HTTPS without user information or fragment")
	errProbeRedirectLimit = errors.New("check target exceeded redirect limit")
	probePortsMu          sync.Mutex
	probePorts            = map[int]struct{}{}
)

func (r *Runtime) AcquireCheckGuard() (application.CheckGuard, error) {
	if err := secureRuntimeDir(r.runtimeDir); err != nil {
		return nil, err
	}
	return runtimeguard.AcquireCheck(r.runtimeDir)
}

// VerifyProxyHTTPS performs the same bounded HTTPS verification as an endpoint
// probe, but through an already-running owner-local SOCKS proxy. TUN startup
// uses it only after route activation and before publishing readiness.
func (r *Runtime) VerifyProxyHTTPS(ctx context.Context, proxyAddress, rawTarget string) error {
	if r == nil {
		return errors.New("TUN HTTPS readiness verifier is unavailable")
	}
	host, rawPort, err := net.SplitHostPort(proxyAddress)
	if err != nil || host != loopbackAddress {
		return errors.New("TUN HTTPS readiness proxy must use the IPv4 loopback address")
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("TUN HTTPS readiness proxy port is invalid")
	}
	target, err := parseProbeURL(rawTarget)
	if err != nil {
		return errors.New("TUN HTTPS readiness target is invalid")
	}
	verifyCtx, cancel := context.WithTimeout(ctx, probeOperationTimeout)
	defer cancel()
	if _, err := r.probeHTTPS(verifyCtx, proxyAddress, target); err != nil {
		return fmt.Errorf("TUN HTTPS readiness failed: %s", safeProbeFailure(err))
	}
	return nil
}

func safeProbeFailure(err error) application.ProbeFailure {
	var probeError *application.ProbeError
	if errors.As(err, &probeError) && probeError.Failure != "" {
		return probeError.Failure
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return application.ProbeFailureTimeout
	}
	if errors.Is(err, context.Canceled) {
		return application.ProbeFailureCanceled
	}
	return application.ProbeFailureNetwork
}

// Probe starts one isolated Xray instance, performs a real HTTPS request
// through its loopback SOCKS inbound, and removes every owned resource before
// returning. It deliberately does not acquire or modify the main runtime lease.
func (r *Runtime) Probe(ctx context.Context, request application.ProbeRequest) (application.ProbeMeasurement, error) {
	ctx, cancel := context.WithTimeout(ctx, probeOperationTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return application.ProbeMeasurement{}, contextProbeError(err)
	}
	target, err := parseProbeURL(request.TargetURL)
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureHTTP, err)
	}
	executable, err := r.lookPath(request.XrayPath)
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(
			application.ProbeFailureXray, fmt.Errorf("find Xray executable: %w", err),
		)
	}
	if err := verifyUnprivilegedExecutable(executable); err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureXray, err)
	}
	port, releasePort, err := reserveProbePort()
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureXray, err)
	}
	defer releasePort()
	config, err := Render(request.Endpoint, port)
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureXray, err)
	}
	if err := secureRuntimeDir(r.runtimeDir); err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureXray, err)
	}
	directory, err := os.MkdirTemp(r.runtimeDir, ".check-*")
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(
			application.ProbeFailureXray, fmt.Errorf("create private check directory: %w", err),
		)
	}
	defer os.RemoveAll(directory)
	if err := os.Chmod(directory, 0o700); err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(
			application.ProbeFailureXray, fmt.Errorf("secure private check directory: %w", err),
		)
	}
	configPath := filepath.Join(directory, "xray.json")
	if err := writePrivateConfig(configPath, config); err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureXray, err)
	}
	environment := withoutProxyVariables(r.environ())
	if err := r.validate(ctx, executable, environment, configPath, config, true); err != nil {
		if ctx.Err() != nil {
			return application.ProbeMeasurement{}, contextProbeError(ctx.Err())
		}
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureXray, err)
	}

	diagnostic := &tailBuffer{limit: diagnosticCaptureLimit}
	diagnosticReader, diagnosticWriter, err := os.Pipe()
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(
			application.ProbeFailureXray, fmt.Errorf("create check diagnostic pipe: %w", err),
		)
	}
	command := r.command(executable, environment, "run", "-c", configPath)
	command.Stdout = diagnosticWriter
	command.Stderr = diagnosticWriter
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := command.Start(); err != nil {
		_ = diagnosticWriter.Close()
		_ = diagnosticReader.Close()
		return application.ProbeMeasurement{}, application.NewProbeError(
			application.ProbeFailureXray, fmt.Errorf("start check Xray: %w", err),
		)
	}
	_ = diagnosticWriter.Close()
	diagnosticDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(diagnostic, diagnosticReader)
		close(diagnosticDone)
	}()
	session := &Session{command: command, done: make(chan struct{})}
	go func() {
		session.mu.Lock()
		session.result = processResult(command.Wait())
		session.mu.Unlock()
		close(session.done)
	}()
	defer func() {
		_ = session.Stop(probeStopTimeout)
		_ = diagnosticReader.Close()
		<-diagnosticDone
	}()

	proxyAddress := net.JoinHostPort(loopbackAddress, strconv.Itoa(port))
	if err := waitForSOCKS(ctx, proxyAddress, session, diagnostic, configPath, config, r.probeReadyTimeout); err != nil {
		return application.ProbeMeasurement{}, err
	}
	measurement, err := r.probeHTTPS(ctx, proxyAddress, target)
	if err != nil {
		return application.ProbeMeasurement{}, err
	}
	return measurement, nil
}

func availableProbePort() (int, error) {
	port, release, err := reserveProbePort()
	if err != nil {
		return 0, err
	}
	release()
	return port, nil
}

func reserveProbePort() (int, func(), error) {
	probePortsMu.Lock()
	defer probePortsMu.Unlock()
	for range 20 {
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(loopbackAddress)})
		if err != nil {
			return 0, nil, fmt.Errorf("allocate check proxy TCP port: %w", err)
		}
		port := listener.Addr().(*net.TCPAddr).Port
		if _, exists := probePorts[port]; exists {
			_ = listener.Close()
			continue
		}
		udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(loopbackAddress), Port: port})
		if err != nil {
			_ = listener.Close()
			continue
		}
		if err := udp.Close(); err != nil {
			_ = listener.Close()
			return 0, nil, fmt.Errorf("release check proxy UDP port: %w", err)
		}
		if err := listener.Close(); err != nil {
			return 0, nil, fmt.Errorf("release check proxy TCP port: %w", err)
		}
		probePorts[port] = struct{}{}
		return port, func() {
			probePortsMu.Lock()
			delete(probePorts, port)
			probePortsMu.Unlock()
		}, nil
	}
	return 0, nil, errors.New("allocate matching TCP and UDP ports for check proxy")
}

func waitForSOCKS(
	ctx context.Context,
	proxyAddress string,
	session *Session,
	diagnostic *tailBuffer,
	configPath string,
	config []byte,
	readinessTimeout time.Duration,
) error {
	if readinessTimeout <= 0 {
		readinessTimeout = probeReadinessTimeout
	}
	readinessCtx, cancel := context.WithTimeout(ctx, readinessTimeout)
	defer cancel()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		connection, err := net.DialTimeout("tcp4", proxyAddress, 100*time.Millisecond)
		if err == nil {
			if deadline, ok := readinessCtx.Deadline(); ok {
				_ = connection.SetDeadline(deadline)
			}
			err = negotiateSOCKS5(connection)
			_ = connection.Close()
			if err == nil {
				return nil
			}
		}
		select {
		case <-session.Done():
			detail := sanitizeXrayDiagnostic(diagnostic.String(), configPath, config)
			if detail == "" {
				if processErr := session.Wait(); processErr != nil {
					detail = processErr.Error()
				} else {
					detail = "Xray exited before its check proxy became ready"
				}
			}
			return application.NewProbeError(application.ProbeFailureXray, errors.New(detail))
		case <-readinessCtx.Done():
			if ctx.Err() != nil {
				return contextProbeError(ctx.Err())
			}
			return application.NewProbeError(application.ProbeFailureTimeout, errors.New("check Xray readiness timed out"))
		case <-ticker.C:
		}
	}
}

func negotiateSOCKS5(connection net.Conn) error {
	if _, err := connection.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	response := make([]byte, 2)
	if _, err := io.ReadFull(connection, response); err != nil {
		return err
	}
	if response[0] != 5 || response[1] != 0 {
		return errors.New("SOCKS5 proxy rejected no-authentication negotiation")
	}
	return nil
}

func (r *Runtime) probeHTTPS(ctx context.Context, proxyAddress string, target *url.URL) (application.ProbeMeasurement, error) {
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            socksDialer(proxyAddress),
		TLSClientConfig:        cloneTLSConfig(r.probeTLSConfig),
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		MaxIdleConns:           0,
		MaxResponseHeaderBytes: 64 << 10,
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(request *http.Request, via []*http.Request) error {
			if len(via) >= probeRedirectLimit {
				return errProbeRedirectLimit
			}
			_, err := parseProbeURL(request.URL.String())
			return err
		},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureHTTP, err)
	}
	request.Header.Set("Accept", "*/*")
	request.Header.Set("User-Agent", "luch-check/1")
	started := time.Now()
	response, err := client.Do(request)
	latency := time.Since(started)
	if err != nil {
		if ctx.Err() != nil {
			return application.ProbeMeasurement{}, contextProbeError(ctx.Err())
		}
		if isTLSError(err) {
			return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureTLS, err)
		}
		if errors.Is(err, errProbeRedirectLimit) || errors.Is(err, errUnsafeProbeURL) {
			return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureHTTP, err)
		}
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureNetwork, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return application.ProbeMeasurement{}, application.NewProbeError(
			application.ProbeFailureHTTP, fmt.Errorf("check target returned HTTP %d", response.StatusCode),
		)
	}
	read, err := io.Copy(io.Discard, io.LimitReader(response.Body, probeBodyLimit+1))
	if err != nil {
		return application.ProbeMeasurement{}, application.NewProbeError(application.ProbeFailureNetwork, err)
	}
	if read > probeBodyLimit {
		return application.ProbeMeasurement{}, application.NewProbeError(
			application.ProbeFailureHTTP, errors.New("check target response body exceeded limit"),
		)
	}
	return application.ProbeMeasurement{Latency: latency}, nil
}

func parseProbeURL(raw string) (*url.URL, error) {
	target, err := url.Parse(raw)
	if err != nil || target.Scheme != "https" || target.Host == "" || target.Hostname() == "" ||
		target.Opaque != "" || target.User != nil || target.Fragment != "" {
		return nil, errUnsafeProbeURL
	}
	return target, nil
}

func socksDialer(proxyAddress string) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp" && network != "tcp4" && network != "tcp6" {
			return nil, fmt.Errorf("unsupported SOCKS network %q", network)
		}
		connection, err := (&net.Dialer{}).DialContext(ctx, "tcp4", proxyAddress)
		if err != nil {
			return nil, err
		}
		stop := context.AfterFunc(ctx, func() { _ = connection.SetDeadline(time.Now()) })
		defer stop()
		if deadline, ok := ctx.Deadline(); ok {
			_ = connection.SetDeadline(deadline)
		}
		if err := negotiateSOCKS5(connection); err != nil {
			connection.Close()
			return nil, err
		}
		host, rawPort, err := net.SplitHostPort(address)
		if err != nil {
			connection.Close()
			return nil, err
		}
		port, err := strconv.Atoi(rawPort)
		if err != nil || port < 1 || port > 65535 {
			connection.Close()
			return nil, errors.New("invalid SOCKS destination port")
		}
		request := []byte{5, 1, 0}
		if ip := net.ParseIP(host); ip != nil {
			if ipv4 := ip.To4(); ipv4 != nil {
				request = append(request, 1)
				request = append(request, ipv4...)
			} else {
				request = append(request, 4)
				request = append(request, ip.To16()...)
			}
		} else {
			if len(host) == 0 || len(host) > 255 {
				connection.Close()
				return nil, errors.New("invalid SOCKS destination hostname")
			}
			request = append(request, 3, byte(len(host)))
			request = append(request, host...)
		}
		request = append(request, byte(port>>8), byte(port))
		if _, err := connection.Write(request); err != nil {
			connection.Close()
			return nil, err
		}
		header := make([]byte, 4)
		if _, err := io.ReadFull(connection, header); err != nil {
			connection.Close()
			return nil, err
		}
		if header[0] != 5 || header[1] != 0 {
			connection.Close()
			return nil, fmt.Errorf("SOCKS5 connect failed with status %d", header[1])
		}
		var remainder int
		switch header[3] {
		case 1:
			remainder = net.IPv4len + 2
		case 4:
			remainder = net.IPv6len + 2
		case 3:
			length := []byte{0}
			if _, err := io.ReadFull(connection, length); err != nil {
				connection.Close()
				return nil, err
			}
			remainder = int(length[0]) + 2
		default:
			connection.Close()
			return nil, errors.New("SOCKS5 proxy returned an invalid address type")
		}
		if _, err := io.CopyN(io.Discard, connection, int64(remainder)); err != nil {
			connection.Close()
			return nil, err
		}
		return connection, nil
	}
}

func contextProbeError(err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return application.NewProbeError(application.ProbeFailureTimeout, err)
	}
	return application.NewProbeError(application.ProbeFailureCanceled, err)
}

func isTLSError(err error) bool {
	var verification *tls.CertificateVerificationError
	var unknownAuthority x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var record tls.RecordHeaderError
	return errors.As(err, &verification) || errors.As(err, &unknownAuthority) ||
		errors.As(err, &hostname) || errors.As(err, &record)
}

func cloneTLSConfig(config *tls.Config) *tls.Config {
	if config == nil {
		return nil
	}
	return config.Clone()
}
