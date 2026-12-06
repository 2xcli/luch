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
	client     *http.Client
	identities IdentityStore
}

// IdentityStore returns a durably persisted installation secret. Errors must
// describe a safe local recovery action without exposing secret file contents.
type IdentityStore interface {
	LoadOrCreate(context.Context) ([32]byte, error)
}

func NewLoader(identities IdentityStore) *Loader {
	return newLoader(http.DefaultTransport, identities)
}

func newLoader(transport http.RoundTripper, identities IdentityStore) *Loader {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Transport: transport,
		Jar:       jar,
		Timeout:   requestTime,
	}
	return &Loader{client: client, identities: identities}
}

func (l *Loader) Load(ctx context.Context, rawURL string) (Result, error) {
	parsed, err := validateURL(rawURL)
	if err != nil {
		return Result{}, err
	}
	// Identity locking and persistence share the existing HTTP budget. Keeping
	// Client.Timeout alone would start a fresh budget only after storage returns.
	ctx, cancel := context.WithTimeout(ctx, requestTime)
	defer cancel()
	origin, err := canonicalHTTPSOrigin(parsed)
	if err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, requestError(ctx, err)
	}
	if l.identities == nil {
		return Result{}, errors.New("subscription identity store is unavailable; restore local identity storage and retry")
	}
	secret, err := l.identities.LoadOrCreate(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, requestError(ctx, err)
		}
		return Result{}, fmt.Errorf("load subscription identity: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, requestError(ctx, err)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodGet, parsed.String(), nil)
	if err != nil {
		return Result{}, errors.New("create subscription request")
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Accept", "text/plain, application/octet-stream;q=0.9, */*;q=0.1")
	request.Header.Set(hwidHeader, hwidForOrigin(secret, origin))

	// Transport and cookies retain the loader's lifetime, but a concurrent Load
	// must never replace another call's secret or redirect callback.
	client := *l.client
	client.CheckRedirect = func(request *http.Request, previous []*http.Request) error {
		if len(previous) > maxRedirects {
			return errRedirectLimit
		}
		targetOrigin, err := canonicalHTTPSOrigin(request.URL)
		if err != nil {
			return errBadRedirect
		}
		// net/http copies the initial headers before CheckRedirect. Always
		// replace its source HWID, including on A -> B -> A and port changes.
		request.Header.Set(hwidHeader, hwidForOrigin(secret, targetOrigin))
		// net/http derives Referer from the previous URL. It may contain tokens.
		request.Header.Del("Referer")
		return nil
	}

	response, err := client.Do(request)
	if err != nil {
		return Result{}, requestError(ctx, err)
	}
	defer response.Body.Close()
	if reason := hwidHeaderRejection(response.Header); reason != hwidAccepted {
		return Result{}, reason.responseError(response.StatusCode)
	}
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return Result{}, fmt.Errorf("subscription server returned HTTP %d", response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxBodyBytes+1))
	if err != nil {
		if ctx.Err() != nil {
			return Result{}, requestError(ctx, err)
		}
		return Result{}, errors.New("read subscription response")
	}
	if len(body) > maxBodyBytes {
		return Result{}, fmt.Errorf("subscription response exceeds %d MiB", maxBodyBytes>>20)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, requestError(ctx, err)
	}
	if response.StatusCode == http.StatusOK && trueHeader(response.Header, "X-Hwid-Active") {
		if reason := hwidDummyRejection(body); reason != hwidAccepted {
			return Result{}, reason.responseError(response.StatusCode)
		}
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
