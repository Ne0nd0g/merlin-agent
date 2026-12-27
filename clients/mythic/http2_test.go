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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestHTTP2Transports sends a request through the h2 and h2c transports that Set builds when it restores the
// protocol client, to a server that speaks only that form of HTTP/2 or records what it was sent.
func TestHTTP2Transports(t *testing.T) {
	const body = "agent message"

	tests := []struct {
		name     string
		protocol string
		insecure bool
		wantErr  string
	}{
		{"h2", "h2", true, ""},
		{"h2 verifies the certificate", "h2", false, "certificate"},
		{"h2c", "h2c", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				data, err := io.ReadAll(r.Body)
				if err != nil || string(data) != body {
					t.Errorf("server read %q, %v; want %q", data, err, body)
				}
				_, _ = io.WriteString(w, r.Proto)
			}))
			if tt.protocol == "h2c" {
				server.Config.Protocols = new(http.Protocols)
				server.Config.Protocols.SetUnencryptedHTTP2(true)
				server.Start()
			} else {
				server.EnableHTTP2 = true
				server.StartTLS()
			}
			defer server.Close()

			client := &Client{Protocol: tt.protocol, insecureTLS: tt.insecure}
			if err := client.Set("ja3", ""); err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequest(http.MethodPost, server.URL, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			resp, err := client.Client.Do(req)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("request error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			got, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			if resp.ProtoMajor != 2 || string(got) != "HTTP/2.0" {
				t.Fatalf("client used %s and the server saw %s, want HTTP/2.0", resp.Proto, got)
			}
		})
	}
}
