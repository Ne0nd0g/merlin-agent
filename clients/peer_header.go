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
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

var errInterruptedPeerFrame = errors.New("peer datagram frame interrupted by a new header")

// peerDatagramHeader recognizes the existing tag-1 header without confusing a
// body fragment with a header merely because it starts with the same tag.
func peerDatagramHeader(packet []byte) bool {
	if len(packet) < 12 || binary.BigEndian.Uint32(packet[:4]) != 1 {
		return false
	}
	length := binary.BigEndian.Uint64(packet[4:12])
	return length > 0 && length <= uint64(int(^uint(0)>>1)) && length >= uint64(len(packet)-12)
}

// readPeerHeader skips orphan UDP fragments after a lost datagram until a new
// tag-1 frame begins. Stream framing still rejects any invalid header.
func readPeerHeader(reader io.Reader, first []byte, datagrams bool) (int, error) {
	if !datagrams {
		n, err := io.ReadFull(reader, first)
		if err != nil {
			return n, err
		}
		if n < 12 || binary.BigEndian.Uint32(first[:4]) != 1 {
			return n, fmt.Errorf("invalid peer frame header")
		}
		return n, nil
	}
	for {
		n, err := reader.Read(first)
		if err != nil {
			return n, err
		}
		if peerDatagramHeader(first[:n]) {
			return n, nil
		}
	}
}
