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

package http

import (
	"testing"

	merlinHTTP "github.com/Ne0nd0g/merlin-agent/v2/http"
)

func TestJA3ReplacementIsAtomic(t *testing.T) {
	client := &Client{Protocol: "https", ClientType: merlinHTTP.HTTP}
	if err := client.Set("ja3", "771,49195,0-10-11,23,0"); err != nil {
		t.Fatal(err)
	}
	if client.ClientType != merlinHTTP.JA3 {
		t.Fatalf("JA3 command selected %s instead of JA3 transport", client.ClientType)
	}
	old := client.Client
	if err := client.Set("ja3", "bad"); err == nil {
		t.Fatal("malformed JA3 was accepted")
	}
	if client.Client != old || client.JA3 != "771,49195,0-10-11,23,0" {
		t.Fatal("invalid JA3 replaced working client")
	}
}
