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
	"strings"
	"testing"

	merlinHTTP "github.com/Ne0nd0g/merlin-agent/v2/http"
)

const parrotJA3 = "771,49195-49199-47,0-10-11-13,23-24,0"

// newParrotClient returns an https Mythic client that starts on its protocol-selected transport.
func newParrotClient() *Client {
	return &Client{Protocol: "https", ClientType: merlinHTTP.HTTP, baseClientType: merlinHTTP.HTTP}
}

// TestParrotValidNameSelectsTransport covers rule 1: a valid name selects the PARROT transport and stores the name.
func TestParrotValidNameSelectsTransport(t *testing.T) {
	client := newParrotClient()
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
		client := newParrotClient()
		old := client.Client
		if err := client.Set("parrot", "NotABrowser"); err == nil {
			t.Fatal("unknown parrot was accepted")
		}
		if client.Client != old || client.Parrot != "" || client.ClientType != merlinHTTP.HTTP {
			t.Fatal("unknown parrot changed the client from its plain start")
		}
	})
	t.Run("after a working parrot", func(t *testing.T) {
		client := newParrotClient()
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
	})
}

// TestParrotEmptyNameRestoresDefault covers rule 3: an empty name returns to the protocol-selected transport.
func TestParrotEmptyNameRestoresDefault(t *testing.T) {
	client := newParrotClient()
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
	client := newParrotClient()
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
	client := newParrotClient()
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
	client := &Client{Protocol: "http", ClientType: merlinHTTP.HTTP, baseClientType: merlinHTTP.HTTP}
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
	if err := client.Set("parrot", ""); err != nil {
		t.Fatalf("empty parrot rejected on the http protocol: %v", err)
	}
}
