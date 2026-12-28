//go:build windows && (http || winhttp || !(http2 || http3 || mythic || smb || tcp || udp))

/*
Merlin is a post-exploitation command and control framework.

This file is part of Merlin.
Copyright (C) 2024 Russel Van Tuyl

Merlin is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
any later version.

Merlin is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with Merlin.  If not, see <http://www.gnu.org/licenses/>.
*/

package winhttp

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// The origin name cannot resolve directly. A successful response therefore
// proves that Client.Do used the named proxy instead of Windows' default route.
func TestWinHTTPExplicitProxyHTTP(t *testing.T) {
	originRequests := make(chan string, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		originRequests <- fmt.Sprintf("%s %s %s %s", r.Method, r.URL.Path, r.Header.Get("X-Check"), body)
		w.Header().Set("X-Origin", "reached")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("reply"))
	}))
	defer origin.Close()
	seen := make(chan string, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- fmt.Sprintf("%s %s", r.Method, r.URL.Host)
		forward := r.Clone(r.Context())
		forward.RequestURI = ""
		forward.URL.Scheme = "http"
		forward.URL.Host = strings.TrimPrefix(origin.URL, "http://")
		forward.Host = forward.URL.Host
		response, err := (&http.Transport{Proxy: nil}).RoundTrip(forward)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = response.Body.Close() }()
		for key, values := range response.Header {
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
		w.WriteHeader(response.StatusCode)
		_, _ = io.Copy(w, response.Body)
	}))
	defer proxy.Close()

	// The builder supplies the URL form; the standalone flag also accepts host:port.
	for _, setting := range []string{proxy.URL, strings.TrimPrefix(proxy.URL, "http://")} {
		client, err := NewHTTPClient("http", setting, false)
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequest(http.MethodPost, "http://unresolvable.invalid:18463/check", bytes.NewBufferString("payload"))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("X-Check", "present")
		response, err := client.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusCreated || response.Header.Get("X-Origin") != "reached" || string(body) != "reply" {
			t.Fatalf("response: status=%d header=%q body=%q", response.StatusCode, response.Header.Get("X-Origin"), body)
		}
		if got := <-seen; got != "POST unresolvable.invalid:18463" {
			t.Fatalf("proxy request = %q", got)
		}
		if got := <-originRequests; got != "POST /check present payload" {
			t.Fatalf("origin request = %q", got)
		}
	}
}

func TestWinHTTPExplicitProxyHTTPS(t *testing.T) {
	originRequests := make(chan string, 1)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		originRequests <- r.Method + " " + r.URL.Path + " " + string(body)
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte("secure reply"))
	}))
	defer origin.Close()
	connects := make(chan string, 1)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT required", http.StatusMethodNotAllowed)
			return
		}
		connects <- r.Host
		up, err := net.Dial("tcp", strings.TrimPrefix(origin.URL, "https://"))
		if err != nil {
			http.Error(w, "origin unavailable", http.StatusBadGateway)
			return
		}
		defer func() { _ = up.Close() }()
		down, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer func() { _ = down.Close() }()
		_, _ = down.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
		done := make(chan struct{})
		go func() { _, _ = io.Copy(up, buffered); close(done) }()
		_, _ = io.Copy(down, up)
		_ = down.Close()
		<-done
	}))
	defer proxy.Close()
	client, err := NewHTTPClient("https", proxy.URL, true)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPut, "https://unresolvable.invalid:18483/secure", bytes.NewBufferString("secret-free payload"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusAccepted || string(body) != "secure reply" {
		t.Fatalf("response: status=%d body=%q", response.StatusCode, body)
	}
	if got := <-connects; got != "unresolvable.invalid:18483" {
		t.Fatalf("CONNECT target = %q", got)
	}
	if got := <-originRequests; got != "PUT /secure secret-free payload" {
		t.Fatalf("origin request = %q", got)
	}
}

func TestWinHTTPExplicitProxyRejectsInvalid(t *testing.T) {
	for _, value := range []string{
		"https://proxy.example:8080", "socks5://proxy.example:8080", "http://user:password@proxy.example:8080",
		"http://proxy.example:", "http://proxy.example:0", "http://proxy.example:65536",
		"http://proxy.example:8080/path", "http://proxy.example:8080?x=1", "not a proxy",
		"http://proxy.example:8080;http=other.example:8080",
	} {
		t.Run(value, func(t *testing.T) {
			client, err := NewHTTPClient("http", value, false)
			if err == nil || client != nil {
				t.Fatalf("accepted %q", value)
			}
			if strings.Contains(err.Error(), "password") || strings.Contains(err.Error(), "user") {
				t.Fatalf("error leaked user-info: %v", err)
			}
		})
	}
}

func TestWinHTTPExplicitProxyDefaultPort(t *testing.T) {
	for _, value := range []string{"http://proxy.example", "proxy.example", "http://[::1]"} {
		client, err := NewHTTPClient("http", value, false)
		if err != nil {
			t.Fatalf("%q: %v", value, err)
		}
		proxy := client.Transport.(*http.Transport).Proxy
		if proxy == nil {
			t.Fatalf("%q: no proxy callback", value)
		}
		request, _ := http.NewRequest(http.MethodGet, "http://example.invalid/", nil)
		endpoint, err := proxy(request)
		if err != nil || endpoint == nil || endpoint.Scheme != "http" || endpoint.Port() != "" {
			t.Fatalf("%q: endpoint=%v error=%v", value, endpoint, err)
		}
	}
}

func TestWinHTTPAutomaticProxyIgnoresGoEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("direct"))
	}))
	defer origin.Close()
	client, err := NewHTTPClient("http", "", false)
	if err != nil {
		t.Fatal(err)
	}
	transport := client.Transport.(*http.Transport)
	if transport.Proxy != nil {
		t.Fatal("empty payload proxy installed a Go proxy callback")
	}
	request, err := http.NewRequest(http.MethodGet, origin.URL, bytes.NewBuffer(nil))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil || string(body) != "direct" {
		t.Fatalf("response: body=%q error=%v", body, err)
	}
}

// Native loopback bypass is not a routing failure. This row checks an error for
// an unavailable explicit proxy and an ordinary destination; it does not prove
// that WinHTTP made no direct connection attempt.
func TestWinHTTPExplicitProxyUnavailableReturnsError(t *testing.T) {
	client, err := NewHTTPClient("http", "http://127.0.0.1:1", false)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodPost, "http://unresolvable.invalid/unavailable", bytes.NewBufferString("body"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Do(request)
	if response != nil {
		_ = response.Body.Close()
	}
	if err == nil {
		t.Fatal("unavailable explicit proxy did not fail")
	}
}

func TestWinHTTPExplicitProxyTLSVerification(t *testing.T) {
	proxy, _ := url.Parse("http://127.0.0.1:1")
	client, err := NewHTTPClient("https", proxy.String(), false)
	if err != nil {
		t.Fatal(err)
	}
	if client.Transport.(*http.Transport).TLSClientConfig == nil || client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify {
		t.Fatal("secure setting did not retain TLS verification")
	}
}
