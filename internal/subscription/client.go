package subscription

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

const (
	maxBodyBytes = 4 << 20
	maxRedirects = 5
	userAgent    = "v2rayN"
	requestTime  = 20 * time.Second
)

var (
	errRedirectLimit = errors.New("subscription redirect limit exceeded")
	errBadRedirect   = errors.New("subscription redirect is not a valid HTTPS URL")
)

type Loader struct {
	client *http.Client
}

func NewLoader() *Loader {
	return newLoader(http.DefaultTransport)
}

func newLoader(transport http.RoundTripper) *Loader {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   requestTime,
	}
	client.CheckRedirect = func(request *http.Request, previous []*http.Request) error {
		if len(previous) > maxRedirects {
			return errRedirectLimit
		}
		if err := validateParsedURL(request.URL); err != nil {
			return errBadRedirect
		}
		// net/http derives Referer from the previous request URL before
		// CheckRedirect runs. Subscription URLs may contain bearer tokens.
		request.Header.Del("Referer")
		return nil
	}
	return &Loader{client: client}
}

func (l *Loader) Load(ctx context.Context, rawURL string) (Result, error) {
	parsed, err := validateURL(rawURL)
	if err != nil {
		return Result{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return Result{}, errors.New("create subscription request")
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Accept", "text/plain, application/octet-stream;q=0.9, */*;q=0.1")

	response, err := l.client.Do(request)
	if err != nil {
		return Result{}, requestError(ctx, err)
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return Result{}, fmt.Errorf("subscription server returned HTTP %d", response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes+1))
	if err != nil {
		return Result{}, errors.New("read subscription response")
	}
	if len(body) > maxBodyBytes {
		return Result{}, fmt.Errorf("subscription response exceeds %d MiB", maxBodyBytes>>20)
	}
	return Parse(body)
}

func validateURL(raw string) (*url.URL, error) {
	if raw == "" || raw != strings.TrimSpace(raw) {
		return nil, errors.New("subscription URL is empty or contains surrounding whitespace")
	}
	parsed, err := url.Parse(raw)
	if err != nil || validateParsedURL(parsed) != nil {
		return nil, errors.New("subscription URL must be an absolute HTTPS URL without credentials or fragment")
	}
	return parsed, nil
}

func validateParsedURL(parsed *url.URL) error {
	if parsed == nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Host == "" || parsed.Hostname() == "" {
		return errors.New("invalid HTTPS URL")
	}
	if parsed.User != nil || parsed.Fragment != "" || parsed.Opaque != "" {
		return errors.New("credentials, fragments, and opaque URLs are not allowed")
	}
	return nil
}

func requestError(ctx context.Context, err error) error {
	if errors.Is(err, errRedirectLimit) {
		return errRedirectLimit
	}
	if errors.Is(err, errBadRedirect) {
		return errBadRedirect
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return errors.New("subscription request cancelled")
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return errors.New("subscription request timed out")
	}
	var timeout interface{ Timeout() bool }
	if errors.As(err, &timeout) && timeout.Timeout() {
		return errors.New("subscription request timed out")
	}
	return errors.New("subscription request failed")
}
