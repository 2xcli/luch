package subscription

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

type fixedIdentityStore [32]byte

func (store fixedIdentityStore) LoadOrCreate(context.Context) ([32]byte, error) {
	return [32]byte(store), nil
}

type identityStoreFunc func(context.Context) ([32]byte, error)

func (function identityStoreFunc) LoadOrCreate(ctx context.Context) ([32]byte, error) {
	return function(ctx)
}

func response(request *http.Request, status int, header http.Header, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     header,
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    request,
	}
}

func TestLoaderUsesCompatibilityHeadersAndRedirectCookies(t *testing.T) {
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.UserAgent() != userAgent {
			return response(request, http.StatusBadRequest, nil, ""), nil
		}
		switch request.URL.Path {
		case "/start":
			return response(request, http.StatusFound, http.Header{
				"Location":   []string{"/list"},
				"Set-Cookie": []string{"passed=yes; Path=/; HttpOnly"},
			}, ""), nil
		case "/list":
			cookie, err := request.Cookie("passed")
			if err != nil || cookie.Value != "yes" {
				return response(request, http.StatusForbidden, nil, ""), nil
			}
			return response(request, http.StatusOK, nil, base64.StdEncoding.EncodeToString([]byte(parserLinkOne))), nil
		default:
			return response(request, http.StatusNotFound, nil, ""), nil
		}
	})

	loader := newLoader(transport, fixedIdentityStore{1})
	result, err := loader.Load(context.Background(), "https://example.test/start")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Endpoints) != 1 || result.Endpoints[0].Name != "Нидерланды 🇳🇱" {
		t.Fatalf("result = %+v", result)
	}
}

func TestLoaderNeverForwardsRedirectReferer(t *testing.T) {
	for _, target := range []string{
		"https://origin.test/list",
		"https://redirect.test/list",
	} {
		t.Run(target, func(t *testing.T) {
			requests := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				if requests == 1 {
					return response(request, http.StatusFound, http.Header{"Location": []string{target}}, ""), nil
				}
				if referer := request.Header.Get("Referer"); referer != "" {
					t.Fatalf("redirect Referer = %q", referer)
				}
				return response(request, http.StatusOK, nil, parserLinkOne), nil
			})

			loader := newLoader(transport, fixedIdentityStore{1})
			result, err := loader.Load(context.Background(), "https://origin.test/bearer-token?secret=value")
			if err != nil {
				t.Fatal(err)
			}
			if requests != 2 || len(result.Endpoints) != 1 {
				t.Fatalf("requests = %d, result = %+v", requests, result)
			}
		})
	}
}

func TestLoaderAllowsExactlyFiveRedirects(t *testing.T) {
	for _, test := range []struct {
		name      string
		redirects int
		wantError bool
	}{
		{name: "five", redirects: 5},
		{name: "six", redirects: 6, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				hop, err := strconv.Atoi(strings.TrimPrefix(request.URL.Path, "/"))
				if err != nil {
					t.Fatalf("parse hop from %q: %v", request.URL.Path, err)
				}
				if hop < test.redirects {
					location := fmt.Sprintf("/%d?secret=hop-%d", hop+1, hop+1)
					return response(request, http.StatusFound, http.Header{"Location": []string{location}}, ""), nil
				}
				return response(request, http.StatusOK, nil, parserLinkOne), nil
			})

			loader := newLoader(transport, fixedIdentityStore{1})
			result, err := loader.Load(context.Background(), "https://example.test/0?secret=start")
			if !test.wantError {
				if err != nil {
					t.Fatal(err)
				}
				if requests != maxRedirects+1 || len(result.Endpoints) != 1 {
					t.Fatalf("requests = %d, result = %+v", requests, result)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "redirect limit") {
				t.Fatalf("redirect error = %v", err)
			}
			if requests != maxRedirects+1 {
				t.Fatalf("requests = %d, want %d", requests, maxRedirects+1)
			}
			if strings.Contains(err.Error(), "example.test") || strings.Contains(err.Error(), "secret") {
				t.Fatalf("URL leaked in error: %v", err)
			}
		})
	}
}

func TestLoaderRejectsUnsafeURL(t *testing.T) {
	loader := NewLoader(nil)
	for _, rawURL := range []string{
		"http://example.com/subscription",
		"https://user:password@example.com/subscription",
		"https://example.com/subscription#secret",
	} {
		if _, err := loader.Load(context.Background(), rawURL); err == nil {
			t.Fatalf("unsafe URL %q was accepted", rawURL)
		}
	}
}

func TestLoaderLimitsResponseSize(t *testing.T) {
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return response(request, http.StatusOK, nil, strings.Repeat("x", maxBodyBytes+1)), nil
	})

	loader := newLoader(transport, fixedIdentityStore{1})
	if _, err := loader.Load(context.Background(), "https://example.test/sub"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("size limit error = %v", err)
	}
}

func TestLoaderStableHWIDAcrossLoadsAndLoaderInstances(t *testing.T) {
	secret := [32]byte{1, 2, 3}
	want := hwidForOrigin(secret, "https://example.test")
	requests := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if got := request.Header.Values(hwidHeader); len(got) != 1 || got[0] != want {
			t.Errorf("HWID = %q, want stable origin identity", got)
		}
		return response(request, http.StatusOK, nil, parserLinkOne), nil
	})
	for range 2 {
		loader := newLoader(transport, fixedIdentityStore(secret))
		for _, rawURL := range []string{
			"https://example.test/first?token=first",
			"https://EXAMPLE.test:443/renamed?token=second",
			"https://example.test.:00443/other-source?token=third",
			"https://example.test:/",
		} {
			if _, err := loader.Load(context.Background(), rawURL); err != nil {
				t.Fatal(err)
			}
		}
	}
	if requests != 8 {
		t.Fatalf("requests = %d, want 8", requests)
	}
}

func TestLoaderPreservesOutgoingASCIIURLs(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want string
	}{
		{"https://EXAMPLE.test.:00443/a%2Fb?token=a%2Bb&token=second", "https://EXAMPLE.test.:00443/a%2Fb?token=a%2Bb&token=second"},
		// NewRequest already removes an empty port, independently of HWID.
		{"https://private_NAME.test:/a?token=value", "https://private_NAME.test/a?token=value"},
		{"https://ab--legacy.test:08443/list", "https://ab--legacy.test:08443/list"},
	} {
		t.Run(test.raw, func(t *testing.T) {
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				if got := request.URL.String(); got != test.want {
					t.Errorf("outgoing URL = %q, want %q", got, test.want)
				}
				return response(request, http.StatusOK, nil, parserLinkOne), nil
			})
			if _, err := newLoader(transport, fixedIdentityStore{1}).Load(context.Background(), test.raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLoaderRedirectHWIDScopeAndCookieLifetime(t *testing.T) {
	secret := [32]byte{1, 2, 3}
	urls := []string{
		"https://origin.test:443/start?token=initial",
		"https://origin.test:443/same?token=same",
		"https://origin.test:8443/other-port",
		"https://redirect.test/other-origin",
		"https://origin.test/back",
	}
	origins := []string{
		"https://origin.test", "https://origin.test", "https://origin.test:8443",
		"https://redirect.test", "https://origin.test",
	}
	requests := 0
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		index := requests % len(urls)
		requests++
		if got := request.URL.String(); got != urls[index] {
			t.Errorf("hop %d URL = %q, want %q", index, got, urls[index])
		}
		if got := request.Header.Values(hwidHeader); len(got) != 1 || got[0] != hwidForOrigin(secret, origins[index]) {
			t.Errorf("hop %d did not use only its target origin's HWID", index)
		}
		if request.Header.Get("Referer") != "" || request.UserAgent() != userAgent ||
			request.Header.Get("Accept") != "text/plain, application/octet-stream;q=0.9, */*;q=0.1" ||
			request.Method != http.MethodGet {
			t.Errorf("hop %d lost compatibility headers or exposed a Referer", index)
		}
		originCookie, originErr := request.Cookie("origin")
		_, targetErr := request.Cookie("target")
		if index == 3 {
			if originErr == nil {
				t.Error("source cookie was sent to an unrelated redirect host")
			}
			if requests > len(urls) && targetErr != nil {
				t.Error("target cookie did not survive the next Load")
			}
		} else {
			if targetErr == nil {
				t.Error("target cookie was sent back to the source host")
			}
			if (index != 0 || requests > len(urls)) && (originErr != nil || originCookie.Value != "yes") {
				t.Errorf("hop %d did not retain the origin cookie", index)
			}
		}
		if index == len(urls)-1 {
			return response(request, http.StatusOK, nil, parserLinkOne), nil
		}
		header := http.Header{"Location": []string{urls[index+1]}}
		switch index {
		case 0:
			header.Set("Set-Cookie", "origin=yes; Path=/; Secure; HttpOnly")
		case 3:
			header.Set("Set-Cookie", "target=yes; Path=/; Secure; HttpOnly")
		}
		return response(request, http.StatusFound, header, ""), nil
	})
	loader := newLoader(transport, fixedIdentityStore(secret))
	jar := loader.client.Jar
	for range 2 {
		if _, err := loader.Load(context.Background(), urls[0]); err != nil {
			t.Fatal(err)
		}
	}
	if requests != 2*len(urls) || loader.client.Jar != jar || loader.client.CheckRedirect != nil {
		t.Fatal("Load changed the shared client or lost requests/cookie lifetime")
	}
}

func TestLoaderReplacesHWIDForEverySupportedRedirectStatus(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			requests := 0
			secret := [32]byte{3}
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				if requests == 1 {
					return response(request, status, http.Header{
						"Location": []string{"https://target.test/list"},
					}, ""), nil
				}
				if request.Header.Get(hwidHeader) != hwidForOrigin(secret, "https://target.test") {
					t.Error("redirect forwarded the initial origin's HWID")
				}
				return response(request, http.StatusOK, nil, parserLinkOne), nil
			})
			if _, err := newLoader(transport, fixedIdentityStore(secret)).Load(context.Background(), "https://origin.test/start"); err != nil {
				t.Fatal(err)
			}
			if requests != 2 {
				t.Fatalf("requests = %d, want 2", requests)
			}
		})
	}
}

func TestLoaderRejectsUnsafeRedirectBeforeRequest(t *testing.T) {
	for _, target := range []string{
		"http://target.test/private-token",
		"https://user:password@target.test/private-token",
		"https://target.test/list#private-token",
		"https:private-token",
		"https://target.test/%ZZ-private-token",
		"https://\u200d.test/private-token",
	} {
		t.Run(target, func(t *testing.T) {
			requests := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				return response(request, http.StatusFound, http.Header{"Location": []string{target}}, ""), nil
			})
			_, err := newLoader(transport, fixedIdentityStore{1}).Load(context.Background(), "https://origin.test/private-token")
			if err == nil || requests != 1 {
				t.Fatalf("requests = %d, error = %v", requests, err)
			}
			for _, private := range []string{"target.test", "origin.test", "private-token", "password"} {
				if strings.Contains(err.Error(), private) {
					t.Fatalf("redirect error exposed request data: %v", err)
				}
			}
		})
	}
}

func TestLoaderDoesNotFetchWithoutSafeIdentity(t *testing.T) {
	for _, test := range []struct {
		name  string
		store IdentityStore
		want  string
	}{
		{"nil store", nil, "identity store is unavailable"},
		{"unsafe store", identityStoreFunc(func(context.Context) ([32]byte, error) {
			return [32]byte{}, errors.New("identity file is unsafe; restore its owner-only permissions and retry")
		}), "restore its owner-only permissions"},
		{"failed persistence", identityStoreFunc(func(context.Context) ([32]byte, error) {
			return [32]byte{}, errors.New("persist identity file: storage unavailable; restore writable storage and retry")
		}), "restore writable storage"},
	} {
		t.Run(test.name, func(t *testing.T) {
			requests := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				return response(request, http.StatusOK, nil, parserLinkOne), nil
			})
			_, err := newLoader(transport, test.store).Load(context.Background(), "https://example.test/private-token")
			if requests != 0 || err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("requests = %d, error = %v", requests, err)
			}
		})
	}
}

func TestLoaderInvalidURLDoesNotOpenIdentityStore(t *testing.T) {
	calls := 0
	store := identityStoreFunc(func(context.Context) ([32]byte, error) {
		calls++
		return [32]byte{}, nil
	})
	loader := NewLoader(store)
	for _, rawURL := range []string{"", "http://example.test", "https://user:password@example.test", "https://\u200d.test/list"} {
		if _, err := loader.Load(context.Background(), rawURL); err == nil {
			t.Fatal("invalid subscription URL was accepted")
		}
	}
	if calls != 0 {
		t.Fatalf("identity store calls = %d, want zero", calls)
	}
}

func TestLoaderIdentityAndRequestShareDeadline(t *testing.T) {
	started := time.Now()
	var identityDeadline time.Time
	store := identityStoreFunc(func(ctx context.Context) ([32]byte, error) {
		var ok bool
		identityDeadline, ok = ctx.Deadline()
		if !ok || identityDeadline.After(started.Add(requestTime+time.Second)) ||
			identityDeadline.Before(started.Add(requestTime-time.Second)) {
			t.Error("identity storage is not bounded by the 20-second Load budget")
		}
		return [32]byte{1}, nil
	})
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		deadline, ok := request.Context().Deadline()
		if !ok || !deadline.Equal(identityDeadline) {
			t.Error("HTTP received a fresh budget after identity storage")
		}
		return response(request, http.StatusOK, nil, parserLinkOne), nil
	})
	if _, err := newLoader(transport, store).Load(context.Background(), "https://example.test/list"); err != nil {
		t.Fatal(err)
	}
}

func TestLoaderIdentityCancellationPreventsHTTP(t *testing.T) {
	for _, mode := range []string{"already canceled", "during storage", "deadline", "late storage success"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
			}
			defer cancel()
			if mode == "already canceled" {
				cancel()
			}
			calls := 0
			store := identityStoreFunc(func(ctx context.Context) ([32]byte, error) {
				calls++
				if mode != "deadline" {
					cancel()
				}
				<-ctx.Done()
				if mode == "late storage success" {
					return [32]byte{1}, nil
				}
				return [32]byte{}, ctx.Err()
			})
			requests := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				return response(request, http.StatusOK, nil, parserLinkOne), nil
			})
			_, err := newLoader(transport, store).Load(ctx, "https://example.test/private-token")
			want := "cancelled"
			if mode == "deadline" {
				want = "timed out"
			}
			if requests != 0 || err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("requests = %d, error = %v", requests, err)
			}
			if mode == "already canceled" && calls != 0 {
				t.Fatalf("pre-canceled Load called storage %d times", calls)
			}
		})
	}
}

func TestLoaderHTTPCancellationAndDeadline(t *testing.T) {
	for _, mode := range []string{"cancellation", "deadline", "client timeout"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			if mode == "deadline" {
				ctx, cancel = context.WithTimeout(context.Background(), 20*time.Millisecond)
			}
			defer cancel()
			requests := 0
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				requests++
				if mode == "cancellation" {
					cancel()
				}
				<-request.Context().Done()
				return nil, request.Context().Err()
			})
			loader := newLoader(transport, fixedIdentityStore{1})
			if mode == "client timeout" {
				loader.client.Timeout = 20 * time.Millisecond
			}
			_, err := loader.Load(ctx, "https://example.test/private-token")
			want := "timed out"
			if mode == "cancellation" {
				want = "cancelled"
			}
			if requests != 1 || err == nil || !strings.Contains(err.Error(), want) ||
				strings.Contains(err.Error(), "example.test") || strings.Contains(err.Error(), "private-token") {
				t.Fatalf("requests = %d, error = %v", requests, err)
			}
		})
	}
}

type canceledResponseBody struct {
	ctx    context.Context
	closed bool
}

func (body *canceledResponseBody) Read([]byte) (int, error) {
	<-body.ctx.Done()
	return 0, body.ctx.Err()
}

func (body *canceledResponseBody) Close() error {
	body.closed = true
	return nil
}

func TestLoaderResponseBodyDeadlineAndClose(t *testing.T) {
	var body *canceledResponseBody
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		body = &canceledResponseBody{ctx: request.Context()}
		result := response(request, http.StatusOK, nil, "")
		result.Body = body
		return result, nil
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := newLoader(transport, fixedIdentityStore{1}).Load(ctx, "https://example.test/private-token")
	if err == nil || !strings.Contains(err.Error(), "timed out") || body == nil || !body.closed {
		t.Fatalf("body closed = %v, error = %v", body != nil && body.closed, err)
	}
}

func TestLoaderPreservesTLSVerificationAndConfiguredTransportProxy(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requests.Add(1)
		if len(request.Header.Get(hwidHeader)) != 64 {
			t.Error("local TLS fixture received no HWID")
		}
		fmt.Fprintln(writer, parserLinkOne)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()

	if _, err := NewLoader(fixedIdentityStore{1}).Load(context.Background(), server.URL); err == nil {
		t.Fatal("untrusted TLS certificate was accepted")
	}
	if requests.Load() != 0 {
		t.Fatal("untrusted TLS reached the subscription handler")
	}

	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	var proxies atomic.Int32
	transport.Proxy = func(*http.Request) (*url.URL, error) {
		proxies.Add(1)
		return nil, nil
	}
	loader := newLoader(transport, fixedIdentityStore{1})
	for range 2 {
		if _, err := loader.Load(context.Background(), server.URL); err != nil {
			t.Fatal(err)
		}
	}
	if loader.client.Transport != transport || proxies.Load() == 0 || requests.Load() != 2 {
		t.Fatal("Load replaced the configured transport, TLS settings or proxy policy")
	}
}

func TestLoaderRetainsIdentityAcrossHTTPAndParseFailureRetries(t *testing.T) {
	want := hwidForOrigin([32]byte{1}, "https://example.test")
	calls := 0
	requests := 0
	store := identityStoreFunc(func(context.Context) ([32]byte, error) {
		calls++
		return [32]byte{1}, nil
	})
	transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
		requests++
		if request.Header.Get(hwidHeader) != want {
			t.Error("retry rotated or omitted HWID")
		}
		switch requests {
		case 1:
			return response(request, http.StatusServiceUnavailable, nil, "private-response"), nil
		case 3:
			return response(request, http.StatusOK, nil, "vmess://private-response"), nil
		default:
			return response(request, http.StatusOK, nil, parserLinkOne), nil
		}
	})
	loader := newLoader(transport, store)
	for index := range 4 {
		_, err := loader.Load(context.Background(), "https://example.test/list")
		if (err != nil) != (index%2 == 0) {
			t.Fatalf("attempt %d error = %v", index+1, err)
		}
	}
	if calls != 4 || requests != 4 {
		t.Fatalf("store calls = %d, requests = %d; failed loads must not auto-retry", calls, requests)
	}
}

func TestLoaderConcurrentCallsKeepImmutableRedirectIdentity(t *testing.T) {
	for _, shared := range []bool{false, true} {
		t.Run(fmt.Sprintf("shared-loader-%t", shared), func(t *testing.T) {
			const count = 24
			type contextKey struct{}
			var ready atomic.Int32
			startRedirects := make(chan struct{})
			transport := roundTripFunc(func(request *http.Request) (*http.Response, error) {
				secret := request.Context().Value(contextKey{}).([32]byte)
				origin := "https://" + request.URL.Host
				if request.Header.Get(hwidHeader) != hwidForOrigin(secret, origin) {
					return nil, errors.New("a concurrent Load replaced the redirect identity")
				}
				if request.URL.Host == "origin.test" {
					if ready.Add(1) == count {
						close(startRedirects)
					}
					select {
					case <-startRedirects:
					case <-request.Context().Done():
						return nil, request.Context().Err()
					}
					return response(request, http.StatusFound, http.Header{
						"Location": []string{"https://target.test/list"},
					}, ""), nil
				}
				return response(request, http.StatusOK, nil, parserLinkOne), nil
			})
			// A real store returns one installation secret. Varying it by call
			// here additionally proves the callback owns an immutable snapshot.
			loader := newLoader(transport, identityStoreFunc(func(ctx context.Context) ([32]byte, error) {
				return ctx.Value(contextKey{}).([32]byte), nil
			}))
			done := make(chan error, count)
			for index := range count {
				secret := [32]byte{byte(index + 1)}
				activeLoader := loader
				if !shared {
					activeLoader = newLoader(transport, fixedIdentityStore(secret))
				}
				go func() {
					ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), contextKey{}, secret), 2*time.Second)
					defer cancel()
					_, err := activeLoader.Load(ctx, "https://origin.test/start")
					done <- err
				}()
			}
			for range count {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
		})
	}
}
