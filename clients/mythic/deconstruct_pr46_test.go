//go:build mythic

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

package mythic

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	hexEncoder "github.com/Ne0nd0g/merlin-agent/v2/transformers/encoders/hex"
	mythicEncoder "github.com/Ne0nd0g/merlin-agent/v2/transformers/encoders/mythic"
	"github.com/Ne0nd0g/merlin-agent/v2/transformers/encrypters/aes"
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/google/uuid"
)

func TestDeconstructTransformerErrors(t *testing.T) {
	id := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	wrongID := uuid.MustParse("22222222-2222-4222-8222-222222222222")
	client := &Client{AgentID: id, MythicID: id}
	client.transformers = append(client.transformers, mythicEncoder.NewEncoder())

	tests := []struct {
		name string
		data []byte
		want string
	}{
		{"invalid Base64", []byte("!"), "illegal base64 data"},
		{"wrong UUID", []byte(base64.StdEncoding.EncodeToString([]byte(wrongID.String() + `{"action":"get_tasking","tasks":[]}`))), "UUID mismatch"},
		{"empty payload", []byte{}, "shorter than the UUID"},
		{"short payload", []byte("eA=="), "shorter than the UUID"},
		{"one byte short of the UUID", []byte(base64.StdEncoding.EncodeToString([]byte(id.String()[:35]))), "shorter than the UUID"},
		{"UUID without a message", []byte(base64.StdEncoding.EncodeToString([]byte(id.String()))), "did not contain a known action"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := client.Deconstruct(tt.data)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Deconstruct error = %v, want %q", err, tt.want)
			}
			if len(got) != 0 {
				t.Fatalf("Deconstruct returned partial messages: %+v", got)
			}
		})
	}
}

// TestSendShortResponse sends real HTTP responses through the default Mythic transformers (mythic,aes).
// A chunked response has an unknown content length, so an empty one gets past the empty response check in Send.
func TestSendShortResponse(t *testing.T) {
	id := uuid.MustParse("11111111-1111-4111-8111-111111111111")

	tests := []struct {
		name string
		body string
	}{
		{"empty chunked", ""},
		{"short", "eA=="},
		{"one byte short of the UUID", base64.StdEncoding.EncodeToString([]byte(id.String()[:35]))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// Flushing the headers before the body forces a chunked response
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
				_, _ = w.Write([]byte(tt.body))
			}))
			defer server.Close()

			client := &Client{AgentID: id, MythicID: id, URL: server.URL, Client: server.Client(), secret: make([]byte, 32)}
			client.transformers = append(client.transformers, mythicEncoder.NewEncoder(), aes.NewEncrypter())

			got, err := client.Send(messages.Base{ID: id, Type: messages.CHECKIN})
			if err == nil || !strings.Contains(err.Error(), "shorter than the UUID") {
				t.Fatalf("Send error = %v, want a short payload error", err)
			}
			if len(got) != 0 {
				t.Fatalf("Send returned partial messages: %+v", got)
			}
		})
	}
}

func TestDeconstructValidPostResponse(t *testing.T) {
	id := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	client := &Client{AgentID: id, MythicID: id}
	client.transformers = append(client.transformers, mythicEncoder.NewEncoder())
	data := []byte(base64.StdEncoding.EncodeToString([]byte(id.String() + `{"action":"post_response","responses":[{"task_id":"task-7","status":"success"}]}`)))

	got, err := client.Deconstruct(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].ID != id || got[0].Type != messages.IDLE || got[0].Token != "task-7" {
		t.Fatalf("Deconstruct returned %+v, want one task acknowledgement", got)
	}
}

func TestDeconstructValidCheckIn(t *testing.T) {
	id := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	callbackID := uuid.MustParse("33333333-3333-4333-8333-333333333333")
	client := &Client{AgentID: id, MythicID: id}
	client.transformers = append(client.transformers, mythicEncoder.NewEncoder())
	data := []byte(base64.StdEncoding.EncodeToString([]byte(id.String() + `{"action":"checkin","status":"success","id":"` + callbackID.String() + `"}`)))

	got, err := client.Deconstruct(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 || client.MythicID != callbackID {
		t.Fatalf("Deconstruct returned %+v and callback ID %s, want successful check-in", got, client.MythicID)
	}
}

func TestDeconstructRejectsConfiguredNonByteTransformer(t *testing.T) {
	client := &Client{}
	client.transformers = append(client.transformers, hexEncoder.NewEncoder(hexEncoder.STRING))
	data := []byte(hex.EncodeToString([]byte(`{"action":"get_tasking","tasks":[]}`)))

	got, err := client.Deconstruct(data)
	if err == nil || !strings.Contains(err.Error(), "transformer hex-string returned unexpected type or nil") {
		t.Fatalf("Deconstruct error = %v, want non-byte transformer error", err)
	}
	if len(got) != 0 {
		t.Fatalf("Deconstruct returned partial messages: %+v", got)
	}
}
