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
	"fmt"
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"io"
)

// ReadDelegate preserves the existing tag-1/uint64-length/Gob peer framing. A
// stream reads exactly one frame; a datagram reader retains the existing 1450
// byte fragments. Buffer space is reserved before reading or decoding its body.
func ReadDelegate(ctx context.Context, client Client, reader io.Reader, datagrams bool) (result messages.Delegate, err error) {
	firstSize := 12
	if datagrams {
		firstSize = 1450
	}
	reservation, err := HopBudget.Wait(ctx, int64(firstSize))
	if err != nil {
		return result, err
	}
	defer func() {
		if err != nil {
			reservation.Release()
		}
	}()
	first := make([]byte, firstSize)
	n, err := readPeerHeader(reader, first, datagrams)
	if err != nil {
		return result, err
	}
	length := binary.BigEndian.Uint64(first[4:12])
	if length == 0 || length > uint64(int(^uint(0)>>1)) {
		return result, fmt.Errorf("invalid peer frame length")
	}
	// Oversized ordinary output retains its established path and can never share
	// a file envelope. Marked file frames must have been bounded by their sender.
	accounted := length <= uint64((envelope.RetainedLimit-16384-int64(firstSize))/3)
	if accounted {
		required := 3*int64(length) + 16384 + int64(firstSize)
		// Length is a conservative opaque input estimate even before Gob decoding.
		if future, e := OpaqueBounds(client, int64(length)); e == nil && future.Scratch > required {
			required = future.Scratch
		}
		if err = reservation.Resize(ctx, required); err != nil {
			return result, err
		}
	} else {
		reservation.Release()
		reservation = nil
	}
	body := make([]byte, int(length))
	copied := copy(body, first[12:n])
	if n-12 > len(body) {
		return result, fmt.Errorf("peer datagram crosses a frame boundary")
	}
	for copied < len(body) {
		if datagrams {
			n, err = reader.Read(first)
			if err == nil && peerDatagramHeader(first[:n]) {
				// A missing UDP fragment can otherwise make a large old frame
				// consume small retries indefinitely. The next retry supplies
				// a complete frame; do not retain this incomplete one.
				err = errInterruptedPeerFrame
			} else if err == nil && (n == 0 || n > len(body)-copied) {
				err = fmt.Errorf("invalid peer datagram fragment")
			}
			if err != nil {
				return result, err
			}
			copied += copy(body[copied:], first[:n])
		} else {
			n, err = io.ReadFull(reader, body[copied:])
			copied += n
			if err != nil {
				return result, err
			}
		}
	}
	if err = gob.NewDecoder(bytes.NewReader(body)).Decode(&result); err != nil {
		return result, err
	}
	if result.FileBearing() && (!accounted || length > uint64(envelope.MessageLimit)) {
		return result, fmt.Errorf("file-bearing peer frame exceeds encoded budget")
	}
	// The decoder owns independent child byte slices. Discard the input before
	// replacing its read allowance with the queued frame's next encoding allowance.
	body = nil
	first = nil
	if err = OwnDelegate(ctx, client, &result, reservation); err != nil {
		return result, err
	}
	reservation = nil // Ownership moved to result, or was released for ordinary data.
	return result, nil
}
