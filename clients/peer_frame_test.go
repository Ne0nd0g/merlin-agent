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
	"time"
)

type envelopeClient struct{ Client }

func (envelopeClient) Get(key string) string {
	switch key {
	case "protocol":
		return "http"
	case "paddingmax":
		return "0"
	case "transforms":
		return "jwe,gob-base"
	}
	return ""
}

type shortReader struct {
	reader io.Reader
	read   int
}

func (r *shortReader) Read(p []byte) (int, error) {
	if len(p) > 7 {
		p = p[:7]
	}
	n, err := r.reader.Read(p)
	r.read += n
	return n, err
}

type packetReader struct{ packets [][]byte }

func (r *packetReader) Read(p []byte) (int, error) {
	if len(r.packets) == 0 {
		return 0, io.EOF
	}
	next := r.packets[0]
	r.packets = r.packets[1:]
	if len(next) > len(p) {
		return 0, io.ErrShortBuffer
	}
	return copy(p, next), nil
}

func encodedPeer(t *testing.T, file bool, size int) []byte {
	t.Helper()
	var data bytes.Buffer
	delegate := messages.Delegate{Agent: uuid.New(), FileTransfer: file, Payload: bytes.Repeat([]byte{0, 255}, size/2)}
	if err := gob.NewEncoder(&data).Encode(delegate); err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, 12+data.Len())
	binary.BigEndian.PutUint32(frame, 1)
	binary.BigEndian.PutUint64(frame[4:], uint64(data.Len()))
	copy(frame[12:], data.Bytes())
	return frame
}
func TestPeerReadCarriesEncodingAllowanceThroughRetry(t *testing.T) {
	for _, datagrams := range []bool{false, true} {
		frame := encodedPeer(t, true, 512<<10)
		var reader io.Reader = &shortReader{reader: bytes.NewReader(frame)}
		if datagrams {
			packets := &packetReader{}
			for len(frame) > 0 {
				size := 1450
				if size > len(frame) {
					size = len(frame)
				}
				packets.packets = append(packets.packets, frame[:size])
				frame = frame[size:]
			}
			reader = packets
		}
		delegate, err := ReadDelegate(context.Background(), envelopeClient{}, reader, datagrams)
		if err != nil {
			t.Fatal(err)
		}
		msg := messages.Base{Type: messages.CHECKIN, Delegates: []messages.Delegate{delegate}}
		used, _ := HopBudget.Usage()
		if used <= int64(len(delegate.Payload)) {
			t.Fatal("queued frame omitted next encoding allowance")
		}
		for i := 0; i < 2; i++ {
			send, bounds, err := ReserveOutbound(envelopeClient{}, msg)
			if err != nil {
				t.Fatal("queued frame could not send", err)
			}
			if bounds.Encoded > envelope.MessageLimit {
				t.Fatal("oversized peer envelope")
			}
			send.Release() // The first iteration represents a failed send and retry.
			stillHeld, _ := HopBudget.Usage()
			if stillHeld != used {
				t.Fatal("retry lost queue ownership")
			}
		}
		msg.Release()
		used, peak := HopBudget.Usage()
		if used != 0 || peak > envelope.RetainedLimit {
			t.Fatal("peer ownership leak or budget overflow", used, peak)
		}
	}
}
func TestPeerBackpressurePrecedesBodyRead(t *testing.T) {
	held, err := HopBudget.Try(envelope.RetainedLimit - 12)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Release()
	frame := encodedPeer(t, true, 1024)
	reader := &shortReader{reader: bytes.NewReader(frame)}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err = ReadDelegate(ctx, envelopeClient{}, reader, false); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if reader.read != 12 {
		t.Fatal("body read before capacity reservation", reader.read)
	}
	used, _ := HopBudget.Usage()
	if used != envelope.RetainedLimit-12 {
		t.Fatal("canceled read leaked reservation", used)
	}
}
func TestOrdinaryPeerFrameKeepsLegacyLargeOutput(t *testing.T) {
	frame := encodedPeer(t, false, 5<<20)
	delegate, err := ReadDelegate(context.Background(), envelopeClient{}, bytes.NewReader(frame), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(delegate.Payload) != 5<<20 || delegate.FileBearing() {
		t.Fatal("ordinary output changed")
	}
	used, _ := HopBudget.Usage()
	if used != 0 {
		t.Fatal("ordinary-only frame retained file budget")
	}
}

func TestEncodingSettlementLeavesResponseReadHeadroom(t *testing.T) {
	frame := encodedPeer(t, true, 512<<10)
	d, err := ReadDelegate(context.Background(), envelopeClient{}, bytes.NewReader(frame), false)
	if err != nil {
		t.Fatal(err)
	}
	msg := messages.Base{Type: messages.CHECKIN, Delegates: []messages.Delegate{d}}
	encoded, bounds, err := ReserveOutbound(envelopeClient{}, msg)
	if err != nil {
		t.Fatal(err)
	}
	// The real transform result is checked separately. This supplies its reserved
	// maximum capacity to verify ownership at the encode-to-network boundary.
	if err = msg.SettleEncoding(encoded, bounds.Encoded); err != nil {
		t.Fatal(err)
	}
	used, _ := HopBudget.Usage()
	if used != int64(cap(d.Payload))+bounds.Encoded {
		t.Fatal("unused scratch survived encoding", used)
	}
	response, err := HopBudget.Try(3 * bounds.Encoded)
	if err != nil {
		t.Fatal("send retained its entire scratch allowance", err)
	}
	response.Release()
	encoded.Release()
	// A failed send keeps only opaque input, and a retry reserves fresh scratch.
	retry, _, err := ReserveOutbound(envelopeClient{}, msg)
	if err != nil {
		t.Fatal(err)
	}
	retry.Release()
	msg.Release()
	used, _ = HopBudget.Usage()
	if used != 0 {
		t.Fatal("settled retry leaked")
	}
}

// A lost UDP fragment can leave several body datagrams ahead of the next
// complete retry. The bounded reader discards them without emitting one error
// and wake-up per fragment.
func TestPeerDatagramReaderResynchronizesAfterOrphanFragments(t *testing.T) {
	HopBudget = envelope.Budget{}
	frame := encodedPeer(t, true, 1024)
	packets := &packetReader{packets: [][]byte{
		bytes.Repeat([]byte{0x71}, 1450),
		bytes.Repeat([]byte{0x72}, 73),
	}}
	for len(frame) > 0 {
		size := 1450
		if size > len(frame) {
			size = len(frame)
		}
		packets.packets = append(packets.packets, frame[:size])
		frame = frame[size:]
	}
	delegate, err := ReadDelegate(context.Background(), envelopeClient{}, packets, true)
	if err != nil {
		t.Fatal(err)
	}
	if !delegate.FileBearing() || len(delegate.Payload) != 1024 || len(packets.packets) != 0 {
		t.Fatal("valid frame after orphan fragments was lost")
	}
	delegate.Release()
	if used, _ := HopBudget.Usage(); used != 0 {
		t.Fatal("orphan recovery leaked budget", used)
	}
}

// A later small acknowledgement must not be consumed as the tail of a large
// frame whose UDP body lost a fragment. The next complete retry remains usable.
func TestPeerDatagramReaderStopsIncompleteBodyAtNewHeader(t *testing.T) {
	HopBudget = envelope.Budget{}
	frame := encodedPeer(t, true, 8192)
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
	if _, err := ReadDelegate(context.Background(), envelopeClient{}, reader, true); !errors.Is(err, errInterruptedPeerFrame) {
		t.Fatal("incomplete frame consumed the next header", err)
	}
	delegate, err := ReadDelegate(context.Background(), envelopeClient{}, reader, true)
	if err != nil {
		t.Fatal("complete retry was lost", err)
	}
	if !delegate.FileBearing() || len(delegate.Payload) != 8192 {
		t.Fatal("retry frame changed")
	}
	delegate.Release()
	if used, _ := HopBudget.Usage(); used != 0 {
		t.Fatal("incomplete frame retained budget", used)
	}
}
