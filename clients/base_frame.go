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
	"context"
	"encoding/binary"
	"fmt"
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/acceptance"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"io"
)

// DecodeBase hands independently decoded opaque children their forwarding
// allowance before releasing the encoded response and decoder work storage.
func DecodeBase(input *envelope.Buffer, decode func([]byte) (messages.Base, error)) (messages.Base, error) {
	defer input.Release()
	msg, err := decode(input.Data)
	if err != nil {
		return msg, err
	}
	if !msg.FileBearing() {
		return msg, nil
	}
	acceptance.Peak("encoded_input_message", int64(len(input.Data)))
	if input.Reservation == nil || int64(len(input.Data)) > envelope.MessageLimit {
		return messages.Base{}, fmt.Errorf("unaccounted file response")
	}
	for i := range msg.Delegates {
		d := &msg.Delegates[i]
		// P2P forwarding copies the opaque bytes once to prepend the existing TLV.
		owner, err := input.Reservation.Split(2*d.EncodedBytes() + 12)
		if err != nil {
			msg.Release()
			return messages.Base{}, err
		}
		d.Own(owner)
	}
	return msg, nil
}

// ReadBase accounts a length-delimited HTTP response before decoding it.
func ReadBase(ctx context.Context, reader io.Reader, length int64, decode func([]byte) (messages.Base, error)) (messages.Base, error) {
	input, err := envelope.ReadBody(ctx, &HopBudget, reader, length)
	if err != nil {
		return messages.Base{}, err
	}
	return DecodeBase(input, decode)
}

// ReadBaseFrame reads exactly one existing tag-1 TLV frame. Stream reads handle
// split headers/coalesced frames; datagrams keep the established 1450-byte format.
func ReadBaseFrame(ctx context.Context, reader io.Reader, datagrams bool, decode func([]byte) (messages.Base, error)) (messages.Base, error) {
	firstSize := 12
	if datagrams {
		firstSize = 1450
	}
	header, err := HopBudget.Wait(ctx, int64(firstSize))
	if err != nil {
		return messages.Base{}, err
	}
	defer header.Release()
	first := make([]byte, firstSize)
	n, err := readPeerHeader(reader, first, datagrams)
	if err != nil {
		return messages.Base{}, err
	}
	length := binary.BigEndian.Uint64(first[4:12])
	if length == 0 || length > uint64(int(^uint(0)>>1)) {
		return messages.Base{}, fmt.Errorf("invalid peer frame length")
	}
	if !datagrams {
		input, e := envelope.ReadBodyWait(ctx, &HopBudget, reader, int64(length))
		if e != nil {
			return messages.Base{}, e
		}
		return DecodeBase(input, decode)
	}
	input := &envelope.Buffer{}
	if size, e := envelope.DecodeSize(int64(length)); e == nil {
		input.Reservation, err = HopBudget.Wait(ctx, size)
		if err != nil {
			return messages.Base{}, err
		}
	}
	input.Data = make([]byte, int(length))
	copied := copy(input.Data, first[12:n])
	if n-12 > len(input.Data) {
		input.Release()
		return messages.Base{}, fmt.Errorf("peer datagram crosses frame boundary")
	}
	for copied < len(input.Data) {
		n, err = reader.Read(first)
		if err == nil && peerDatagramHeader(first[:n]) {
			err = errInterruptedPeerFrame
		}
		if err != nil || n == 0 || n > len(input.Data)-copied {
			input.Release()
			if err == nil {
				err = fmt.Errorf("invalid peer datagram fragment")
			}
			return messages.Base{}, err
		}
		copied += copy(input.Data[copied:], first[:n])
	}
	return DecodeBase(input, decode)
}
