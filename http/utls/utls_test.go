/*
Merlin is a post-exploitation command and control framework.

This file is part of Merlin.
Copyright (C) 2026 Russel Van Tuyl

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

package utls

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// deterministicNames are the parrot names whose ClientHello is fixed, so a single handshake proves the name works.
var deterministicNames = []string{
	"HelloGolang",
	"HelloFirefox_Auto", "HelloFirefox_55", "HelloFirefox_56", "HelloFirefox_63", "HelloFirefox_65",
	"HelloFirefox_99", "HelloFirefox_102", "HelloFirefox_105", "HelloFirefox_120",
	"HelloChrome_Auto", "HelloChrome_58", "HelloChrome_62", "HelloChrome_70", "HelloChrome_72",
	"HelloChrome_83", "HelloChrome_87", "HelloChrome_96", "HelloChrome_100", "HelloChrome_102",
	"HelloChrome_106_Shuffle", "HelloChrome_115_PQ", "HelloChrome_120", "HelloChrome_120_PQ",
	"HelloChrome_131", "HelloChrome_133",
	"HelloIOS_Auto", "HelloIOS_11_1", "HelloIOS_12_1", "HelloIOS_13", "HelloIOS_14",
	"HelloAndroid_11_OkHttp",
	"HelloEdge_Auto", "HelloEdge_85", "HelloEdge_106",
	"HelloSafari_Auto", "HelloSafari_16_0",
	"Hello360_Auto", "Hello360_7_5", "Hello360_11_0",
	"HelloQQ_Auto", "HelloQQ_11_1",
}

// randomizedNames pick a fresh ClientHello for every connection. HelloRandomizedNoALPN in particular fails some
// handshakes at random, so the test retries them.
var randomizedNames = []string{"HelloRandomized", "HelloRandomizedALPN", "HelloRandomizedNoALPN"}

// handshake sends one request to the loopback TLS server through the named parrot and reports whether it succeeded.
func handshake(t *testing.T, serverURL, name string) error {
	t.Helper()
	transport, err := NewTransportFromParrot(name, true, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: transport}
	resp, err := client.Get(serverURL)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, err = io.ReadAll(resp.Body)
	return err
}

// TestParrotNamesHandshake confirms every accepted parrot name completes a TLS handshake against a loopback server.
func TestParrotNamesHandshake(t *testing.T) {
	// Enable HTTP/2 so the server offers both h2 and http/1.1 via ALPN; browser hellos that offer only h2
	// otherwise get a fatal no_application_protocol alert from a plain http/1.1 server.
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	for _, name := range deterministicNames {
		t.Run(name, func(t *testing.T) {
			if err := handshake(t, server.URL, name); err != nil {
				t.Fatalf("%s did not complete a handshake: %v", name, err)
			}
		})
	}

	for _, name := range randomizedNames {
		t.Run(name, func(t *testing.T) {
			var last error
			for attempt := 0; attempt < 8; attempt++ {
				if last = handshake(t, server.URL, name); last == nil {
					return
				}
			}
			t.Fatalf("%s did not complete a handshake in eight tries: %v", name, last)
		})
	}
}

// TestParrotNamesRefused confirms the empty uTLS template and an unknown name are rejected by the name lookup.
func TestParrotNamesRefused(t *testing.T) {
	for _, name := range []string{"HelloCustom", "NotABrowser", ""} {
		if _, err := ParrotStringToClientHelloID(name); err == nil {
			t.Errorf("parrot name %q was accepted but should be refused", name)
		}
	}
}

// TestParrotNamesCaseInsensitive confirms the lookup ignores case, as the agent's command handling relies on.
func TestParrotNamesCaseInsensitive(t *testing.T) {
	if _, err := ParrotStringToClientHelloID(strings.ToLower("HelloChrome_133")); err != nil {
		t.Fatalf("lowercase name rejected: %v", err)
	}
}

// serverNameProbe observes the ClientHello at the TLS server and tunnels named
// destinations through a local proxy without relying on external DNS.
func serverNameProbe(t *testing.T) (*httptest.Server, *url.URL, <-chan string, <-chan string) {
	t.Helper()
	names := make(chan string, 16)
	connectTargets := make(chan string, 16)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = io.WriteString(w, "ok")
	}))
	server.TLS = &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		names <- hello.ServerName
		return nil, nil
	}}
	server.StartTLS()
	t.Cleanup(server.Close)

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		connectTargets <- req.Host
		upstream, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			t.Errorf("proxy dial: %v", err)
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		client, buffered, err := w.(http.Hijacker).Hijack()
		if err != nil {
			_ = upstream.Close()
			t.Errorf("proxy hijack: %v", err)
			return
		}
		defer func() { _ = client.Close(); _ = upstream.Close() }()
		if _, err = buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			t.Errorf("proxy response: %v", err)
			return
		}
		if err = buffered.Flush(); err != nil {
			t.Errorf("proxy flush: %v", err)
			return
		}
		var copyDone sync.WaitGroup
		copyDone.Add(1)
		go func() {
			defer copyDone.Done()
			_, _ = io.Copy(upstream, buffered)
		}()
		_, _ = io.Copy(client, upstream)
		_ = client.Close()
		_ = upstream.Close()
		copyDone.Wait()
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	return server, proxyURL, names, connectTargets
}

func observedServerName(t *testing.T, transport *Transport, target string, names <-chan string) string {
	t.Helper()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	response, err := client.Get(target)
	if err != nil {
		t.Fatalf("request to %s failed: %v", target, err)
	}
	if response != nil {
		_ = response.Body.Close()
	}
	select {
	case name := <-names:
		return name
	case <-time.After(5 * time.Second):
		t.Fatalf("no ClientHello observed for %s", target)
		return ""
	}
}

func TestServerNameJA3UsesEachRequestHost(t *testing.T) {
	_, proxyURL, names, targets := serverNameProbe(t)
	proxy := func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	const ja3 = "771,49195-49199-47,0-10-11-13,23-24,0"
	first, err := NewTransportFromJA3(ja3, true, proxy)
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewTransportFromJA3(ja3, true, proxy)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		transport *Transport
		host      string
	}{
		{first, "mythic.check.test:18483"},
		{first, "rotated.check.test:18484"},
		{second, "another.check.test:18485"},
	} {
		got := observedServerName(t, row.transport, "https://"+row.host+"/", names)
		want := strings.Split(row.host, ":")[0]
		if got != want {
			t.Errorf("SNI for %s = %q; want %q", row.host, got, want)
		}
		select {
		case target := <-targets:
			if target != row.host {
				t.Errorf("CONNECT target = %q; want %q", target, row.host)
			}
		default:
			t.Errorf("no CONNECT target observed for %s", row.host)
		}
	}
}

func TestServerNameParrotUsesRequestHost(t *testing.T) {
	_, proxyURL, names, targets := serverNameProbe(t)
	proxy := func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	transport, err := NewTransportFromParrot("HelloFirefox_120", true, proxy)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"parrot.check.test:18483", "next.check.test:18484"} {
		got := observedServerName(t, transport, "https://"+host+"/", names)
		want := strings.Split(host, ":")[0]
		if got != want {
			t.Errorf("SNI for %s = %q; want %q", host, got, want)
		}
		if target := <-targets; target != host {
			t.Errorf("CONNECT target = %q; want %q", target, host)
		}
	}
}

func TestServerNameIPLiteralHasNoSNI(t *testing.T) {
	server, proxyURL, names, targets := serverNameProbe(t)
	const ja3 = "771,49195-49199-47,0-10-11-13,23-24,0"
	ja3Transport, err := NewTransportFromJA3(ja3, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	parrotTransport, err := NewTransportFromParrot("HelloFirefox_120", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, transport := range []*Transport{ja3Transport, parrotTransport} {
		if got := observedServerName(t, transport, server.URL, names); got != "" {
			t.Errorf("SNI for bare IP URL %s = %q; want empty", server.URL, got)
		}
	}

	proxy := func(*http.Request) (*url.URL, error) { return proxyURL, nil }
	proxyJA3, err := NewTransportFromJA3(ja3, true, proxy)
	if err != nil {
		t.Fatal(err)
	}
	proxyParrot, err := NewTransportFromParrot("HelloFirefox_120", true, proxy)
	if err != nil {
		t.Fatal(err)
	}
	const ipv6Target = "[::1]:18483"
	for _, transport := range []*Transport{proxyJA3, proxyParrot} {
		if got := observedServerName(t, transport, "https://"+ipv6Target+"/", names); got != "" {
			t.Errorf("SNI for IPv6 URL = %q; want empty", got)
		}
		if target := <-targets; target != ipv6Target {
			t.Errorf("CONNECT target = %q; want %q", target, ipv6Target)
		}
	}
}
