package subscription

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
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

	loader := newLoader(transport)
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

			loader := newLoader(transport)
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

			loader := newLoader(transport)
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
	loader := NewLoader()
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

	loader := newLoader(transport)
	if _, err := loader.Load(context.Background(), "https://example.test/sub"); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("size limit error = %v", err)
	}
}
