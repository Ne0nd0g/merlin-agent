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

package clients

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/gob"
	"errors"
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"github.com/google/uuid"
	"io"
	"testing"
)

func TestBaseReceiveOwnsForwardingAndPreservesFollowingFrame(t *testing.T) {
	for _, packet := range []bool{false, true} {
		t.Run(map[bool]string{false: "stream", true: "datagram"}[packet], func(t *testing.T) {
			HopBudget = envelope.Budget{}
			original := messages.Base{ID: uuid.New(), Type: messages.IDLE, Delegates: []messages.Delegate{{Agent: uuid.New(), FileTransfer: true, Payload: make([]byte, 512<<10)}}}
			var encoded bytes.Buffer
			if err := gob.NewEncoder(&encoded).Encode(original); err != nil {
				t.Fatal(err)
			}
			framed := make([]byte, 12+encoded.Len())
			binary.BigEndian.PutUint32(framed, 1)
			binary.BigEndian.PutUint64(framed[4:], uint64(encoded.Len()))
			copy(framed[12:], encoded.Bytes())
			var reader io.Reader
			if packet {
				p := &packetReader{}
				for start := 0; start < len(framed); start += 1450 {
					end := start + 1450
					if end > len(framed) {
						end = len(framed)
					}
					p.packets = append(p.packets, framed[start:end])
				}
				reader = p
			} else {
				reader = &shortReader{reader: bytes.NewReader(append(framed, framed...))}
			}
			decode := func(data []byte) (messages.Base, error) {
				var m messages.Base
				err := gob.NewDecoder(bytes.NewReader(data)).Decode(&m)
				return m, err
			}
			got, err := ReadBaseFrame(context.Background(), reader, packet, decode)
			if err != nil {
				t.Fatal(err)
			}
			if used, peak := HopBudget.Usage(); used != 2*got.Delegates[0].EncodedBytes()+12 || peak > envelope.RetainedLimit {
				t.Fatal(used, peak)
			}
			got.Release()
			if !packet {
				next, err := ReadBaseFrame(context.Background(), reader, false, decode)
				if err != nil {
					t.Fatal("following frame", err)
				}
				next.Release()
			}
			if used, _ := HopBudget.Usage(); used != 0 {
				t.Fatal("leaked", used)
			}
		})
	}
}

func TestRequestBodyReleasesTransportOwnership(t *testing.T) {
	var budget envelope.Budget
	ticket, _ := budget.Try(1024)
	body := OwnRequestBody(io.NopCloser(bytes.NewReader(make([]byte, 1024))), ticket)
	if _, err := io.Copy(io.Discard, body); err != nil {
		t.Fatal(err)
	}
	if used, _ := budget.Usage(); used != 1024 {
		t.Fatal("released before transport close")
	}
	if err := body.Close(); err != nil {
		t.Fatal(err)
	}
	if used, _ := budget.Usage(); used != 0 {
		t.Fatal("request storage retained")
	}
}

func TestRequestRedirectReadersShareOneOwner(t *testing.T) {
	var budget envelope.Budget
	ticket, _ := budget.Try(1024)
	data := make([]byte, 1024)
	first := OwnRequestBody(io.NopCloser(bytes.NewReader(data)), ticket)
	releaseFactory := first.Hold()
	_ = first.Close()
	if used, _ := budget.Usage(); used != 1024 {
		t.Fatal("redirect factory lost ownership")
	}
	second := first.Fork(io.NopCloser(bytes.NewReader(data)))
	releaseFactory()
	if used, _ := budget.Usage(); used != 1024 {
		t.Fatal("async transport reader lost ownership")
	}
	_ = second.Close()
	releaseFactory()
	if used, _ := budget.Usage(); used != 0 {
		t.Fatal("redirect owner leaked")
	}
}

// An incomplete datagram body must stop at a new frame header so a later
// complete server reply can still reach the child on the same UDP socket.
func TestBaseDatagramReaderStopsIncompleteBodyAtNewHeader(t *testing.T) {
	HopBudget = envelope.Budget{}
	original := messages.Base{ID: uuid.New(), Type: messages.IDLE, Delegates: []messages.Delegate{{Agent: uuid.New(), FileTransfer: true, Payload: bytes.Repeat([]byte{0x72}, 8192)}}}
	var encoded bytes.Buffer
	if err := gob.NewEncoder(&encoded).Encode(original); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 12+encoded.Len())
	binary.BigEndian.PutUint32(frame, 1)
	binary.BigEndian.PutUint64(frame[4:], uint64(encoded.Len()))
	copy(frame[12:], encoded.Bytes())
	var fragments [][]byte
	for len(frame) > 0 {
		size := 1450
		if size > len(frame) {
			size = len(frame)
		}
		fragments = append(fragments, frame[:size])
		frame = frame[size:]
	}
	if len(fragments) < 4 {
		t.Fatal("fixture did not span enough datagrams")
	}
	reader := &packetReader{packets: append(append(append([][]byte{}, fragments[:2]...), fragments...), fragments...)}
	decode := func(data []byte) (messages.Base, error) {
		var result messages.Base
		err := gob.NewDecoder(bytes.NewReader(data)).Decode(&result)
		return result, err
	}
	if _, err := ReadBaseFrame(context.Background(), reader, true, decode); !errors.Is(err, errInterruptedPeerFrame) {
		t.Fatal("incomplete reply consumed the next header", err)
	}
	got, err := ReadBaseFrame(context.Background(), reader, true, decode)
	if err != nil {
		t.Fatal("complete reply retry was lost", err)
	}
	if len(got.Delegates) != 1 || len(got.Delegates[0].Payload) != 8192 {
		t.Fatal("retry reply changed")
	}
	got.Release()
	if used, _ := HopBudget.Usage(); used != 0 {
		t.Fatal("incomplete reply retained budget", used)
	}
}
