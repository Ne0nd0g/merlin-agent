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

package jwe

import (
	"bytes"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func TestCompactJWERoundTripAndAlgorithm(t *testing.T) {
	key := []byte("agent-jwe-test-key")
	plaintext := []byte("merlin message")
	transformer := NewEncrypter()

	serialized, err := transformer.Construct(plaintext, key)
	if err != nil {
		t.Fatalf("construct JWE: %v", err)
	}
	parsed, err := jose.ParseEncryptedCompact(string(serialized), []jose.KeyAlgorithm{jose.PBES2_HS512_A256KW}, []jose.ContentEncryption{jose.A256GCM})
	if err != nil {
		t.Fatalf("parse compact PBES2/A256GCM JWE: %v", err)
	}
	if parsed.Header.Algorithm != string(jose.PBES2_HS512_A256KW) {
		t.Fatalf("unexpected key algorithm %q", parsed.Header.Algorithm)
	}
	decoded, err := transformer.Deconstruct(serialized, key)
	if err != nil {
		t.Fatalf("deconstruct JWE: %v", err)
	}
	if !bytes.Equal(decoded.([]byte), plaintext) {
		t.Fatalf("roundtrip changed plaintext")
	}

	directKey := bytes.Repeat([]byte{0x42}, 32)
	encrypter, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.DIRECT, Key: directKey}, nil)
	if err != nil {
		t.Fatalf("construct direct encrypter: %v", err)
	}
	encrypted, err := encrypter.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("encrypt direct JWE: %v", err)
	}
	direct, err := encrypted.CompactSerialize()
	if err != nil {
		t.Fatalf("serialize direct JWE: %v", err)
	}
	if _, err := transformer.Deconstruct([]byte(direct), directKey); err == nil {
		t.Fatal("accepted a direct-key JWE outside the agent's PBES2 contract")
	}
	if _, err := transformer.Deconstruct([]byte("malformed"), key); err == nil {
		t.Fatal("accepted a malformed JWE")
	}
}
