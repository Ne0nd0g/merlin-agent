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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
