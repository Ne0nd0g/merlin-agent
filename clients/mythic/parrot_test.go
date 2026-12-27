//go:build mythic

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

package mythic

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	merlinHTTP "github.com/Ne0nd0g/merlin-agent/v2/http"
)

const parrotJA3 = "771,49195-49199-47,0-10-11-13,23-24,0"

// newParrotClient returns a Mythic client that starts on a working protocol-selected transport.
func newParrotClient(t *testing.T, protocol string) *Client {
	t.Helper()
	transport, err := merlinHTTP.NewHTTPClient(merlinHTTP.Config{ClientType: merlinHTTP.HTTP, Insecure: true, Protocol: protocol})
	if err != nil {
		t.Fatal(err)
	}
	return &Client{Protocol: protocol, Client: transport, ClientType: merlinHTTP.HTTP, baseClientType: merlinHTTP.HTTP, insecureTLS: true}
}

// requireConnects sends a request through the client's current transport, as the agent's next check-in would.
func requireConnects(t *testing.T, client *Client) {
	t.Helper()
	if client.Client == nil {
		t.Fatal("the client has no transport")
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	if client.Protocol == "https" {
		server.StartTLS()
	} else {
		server.Start()
	}
	defer server.Close()
	request, err := http.NewRequest(http.MethodPost, server.URL, strings.NewReader("check-in"))
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Client.Do(request)
	if err != nil {
		t.Fatalf("the next request failed: %v", err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("the next request returned %d", response.StatusCode)
	}
}

// TestParrotValidNameSelectsTransport covers rule 1: a valid name selects the PARROT transport and stores the name.
func TestParrotValidNameSelectsTransport(t *testing.T) {
	client := newParrotClient(t, "https")
	if err := client.Set("parrot", "HelloChrome_Auto"); err != nil {
		t.Fatalf("valid parrot rejected: %v", err)
	}
	if client.ClientType != merlinHTTP.PARROT {
		t.Fatalf("parrot selected %s instead of the PARROT transport", client.ClientType)
	}
	if client.Parrot != "HelloChrome_Auto" {
		t.Fatalf("parrot field = %q, want HelloChrome_Auto", client.Parrot)
	}
	if client.Client == nil {
		t.Fatal("parrot left the client without a transport")
	}
}

// TestParrotUnknownNameKeepsTransport covers rule 2: an unknown name returns an error and changes nothing,
// both after a working parrot and from a plain start.
func TestParrotUnknownNameKeepsTransport(t *testing.T) {
	t.Run("from a plain start", func(t *testing.T) {
		client := newParrotClient(t, "https")
		old := client.Client
		if err := client.Set("parrot", "NotABrowser"); err == nil {
			t.Fatal("unknown parrot was accepted")
		}
		if client.Client != old || client.Parrot != "" || client.ClientType != merlinHTTP.HTTP {
			t.Fatal("unknown parrot changed the client from its plain start")
		}
		requireConnects(t, client)
	})
	t.Run("after a working parrot", func(t *testing.T) {
		client := newParrotClient(t, "https")
		if err := client.Set("parrot", "HelloChrome_Auto"); err != nil {
			t.Fatal(err)
		}
		old := client.Client
		if err := client.Set("parrot", "NotABrowser"); err == nil {
			t.Fatal("unknown parrot was accepted")
		}
		if client.Client != old || client.Parrot != "HelloChrome_Auto" || client.ClientType != merlinHTTP.PARROT {
			t.Fatal("unknown parrot replaced the working parrot client")
		}
		requireConnects(t, client)
	})
}

// TestParrotEmptyNameRestoresDefault covers rule 3: an empty name returns to the protocol-selected transport.
func TestParrotEmptyNameRestoresDefault(t *testing.T) {
	client := newParrotClient(t, "https")
	if err := client.Set("parrot", "HelloChrome_Auto"); err != nil {
		t.Fatal(err)
	}
	if err := client.Set("parrot", ""); err != nil {
		t.Fatalf("empty parrot rejected: %v", err)
	}
	if client.ClientType != merlinHTTP.HTTP || client.Parrot != "" {
		t.Fatalf("empty parrot did not restore the default: type=%s parrot=%q", client.ClientType, client.Parrot)
	}
}

// TestParrotEmptyNameKeepsActiveJA3 covers rule 3's JA3 clause: with a JA3 active, an empty parrot clears only
// the parrot field and leaves the JA3 transport in place.
func TestParrotEmptyNameKeepsActiveJA3(t *testing.T) {
	client := newParrotClient(t, "https")
	if err := client.Set("ja3", parrotJA3); err != nil {
		t.Fatal(err)
	}
	ja3Client := client.Client
	if err := client.Set("parrot", ""); err != nil {
		t.Fatalf("empty parrot rejected while a JA3 was active: %v", err)
	}
	if client.ClientType != merlinHTTP.JA3 || client.JA3 != parrotJA3 || client.Client != ja3Client {
		t.Fatal("empty parrot disturbed the active JA3 transport")
	}
}

// TestParrotReplacesActiveJA3 covers rule 4: a valid name replaces an active JA3 and clears the JA3 field.
func TestParrotReplacesActiveJA3(t *testing.T) {
	client := newParrotClient(t, "https")
	if err := client.Set("ja3", parrotJA3); err != nil {
		t.Fatal(err)
	}
	if err := client.Set("parrot", "HelloChrome_Auto"); err != nil {
		t.Fatalf("parrot rejected while a JA3 was active: %v", err)
	}
	if client.ClientType != merlinHTTP.PARROT || client.Parrot != "HelloChrome_Auto" || client.JA3 != "" {
		t.Fatalf("parrot did not replace the JA3: type=%s parrot=%q ja3=%q", client.ClientType, client.Parrot, client.JA3)
	}
}

// TestParrotRefusedOnClearTextProtocol covers rule 5: a non-empty name is refused on a protocol the parrot client
// cannot use, with an error that names the protocol, and the agent keeps its transport. An empty name still works.
func TestParrotRefusedOnClearTextProtocol(t *testing.T) {
	client := newParrotClient(t, "http")
	old := client.Client
	err := client.Set("parrot", "HelloChrome_Auto")
	if err == nil {
		t.Fatal("parrot accepted on the http protocol")
	}
	if !strings.Contains(err.Error(), "http") {
		t.Fatalf("parrot error does not name the protocol: %v", err)
	}
	if client.Client != old || client.Parrot != "" || client.ClientType != merlinHTTP.HTTP {
		t.Fatal("refused parrot still changed the client")
	}
	requireConnects(t, client)
	if err := client.Set("parrot", ""); err != nil {
		t.Fatalf("empty parrot rejected on the http protocol: %v", err)
	}
}

// TestClearingJA3ClearsParrot covers a JA3 cleared after a parrot: the client is back on its protocol-selected
// transport, so it must not still report a parrot.
func TestClearingJA3ClearsParrot(t *testing.T) {
	client := newParrotClient(t, "https")
	if err := client.Set("parrot", "HelloChrome_Auto"); err != nil {
		t.Fatal(err)
	}
	if err := client.Set("ja3", ""); err != nil {
		t.Fatal(err)
	}
	if client.ClientType != merlinHTTP.HTTP || client.Parrot != "" || client.JA3 != "" {
		t.Fatalf("cleared client: type=%s parrot=%q ja3=%q", client.ClientType, client.Parrot, client.JA3)
	}
	requireConnects(t, client)
}

// start builds a client the way the agent does at startup.
func start(protocol, parrot string) (*Client, error) {
	return New(Config{Protocol: protocol, URL: protocol + "://127.0.0.1/", PayloadID: "11111111-1111-4111-8111-111111111111",
		AuthPackage: "rsa", Padding: "0", Transformers: "mythic", InsecureTLS: true, Parrot: parrot})
}

// TestStartupParrotUsed covers a parrot set before the agent starts, on the protocols that can carry it.
func TestStartupParrotUsed(t *testing.T) {
	for _, protocol := range []string{"https"} {
		client, err := start(protocol, "HelloChrome_Auto")
		if err != nil {
			t.Fatal(err)
		}
		if client.ClientType != merlinHTTP.PARROT || client.Parrot != "HelloChrome_Auto" {
			t.Fatalf("%s: started with type=%s parrot=%q", protocol, client.ClientType, client.Parrot)
		}
		if protocol == "https" {
			requireConnects(t, client)
		}
	}
}

// TestStartupParrotIgnoredWithoutTLS covers a parrot set before the agent starts, on the other protocols. The agent must
// start exactly as it does without one, including the error when a build leaves that protocol's client out.
func TestStartupParrotIgnoredWithoutTLS(t *testing.T) {
	for _, protocol := range []string{"http"} {
		plain, plainErr := start(protocol, "")
		client, err := start(protocol, "HelloChrome_Auto")
		if fmt.Sprint(err) != fmt.Sprint(plainErr) {
			t.Fatalf("%s: started with error %v, want %v", protocol, err, plainErr)
		}
		if client.ClientType != plain.ClientType || client.Parrot != "" {
			t.Fatalf("%s: started with type=%s parrot=%q, want type=%s", protocol, client.ClientType, client.Parrot, plain.ClientType)
		}
		if protocol == "http" {
			requireConnects(t, client)
		}
	}
}
