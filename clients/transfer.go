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
	"fmt"
	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"github.com/Ne0nd0g/merlin-message/jobs"
	"strconv"
	"strings"
)

// TransferBounds checks the selected geometry against the current configured
// transforms before a sender reads its next chunk or a receiver opens a partial.
func TransferBounds(client Client, frame jobs.Transfer) (envelope.Sizes, error) {
	if client == nil {
		return envelope.Sizes{}, fmt.Errorf("file transfer client configuration unavailable")
	}
	padding, err := strconv.Atoi(client.Get("paddingmax"))
	if err != nil || padding < 0 {
		return envelope.Sizes{}, fmt.Errorf("invalid file transfer padding")
	}
	msg := messages.Base{Type: messages.JOBS, Payload: []jobs.Job{{Type: jobs.TRANSFER, Payload: frame}}}
	input, err := msg.ContentBound(frame.ChunkSize, padding)
	if err != nil {
		return envelope.Sizes{}, err
	}
	protocol := strings.ToLower(client.Get("protocol"))
	peer := strings.HasPrefix(protocol, "tcp") || strings.HasPrefix(protocol, "udp") || strings.HasPrefix(protocol, "smb")
	return envelope.Bound(input, strings.Split(client.Get("transforms"), ","), peer)
}

// HopBudget follows encoded file buffers through this Agent's queues and sends.
// It does not count the one immutable raw chunk owned by its transfer sender.
var HopBudget envelope.Budget

// ReserveOutbound reserves transform/wrapper scratch before padding or encoding.
// Existing opaque queue ownership is included in the bound and counted once.
func ReserveOutbound(client Client, msg messages.Base) (*envelope.Reservation, envelope.Sizes, error) {
	if !msg.FileBearing() {
		return nil, envelope.Sizes{}, nil
	}
	bounds, err := OutboundBounds(client, msg)
	if err != nil {
		return nil, envelope.Sizes{}, err
	}
	needed := bounds.Scratch - msg.ReservedBytes()
	if needed < 0 {
		needed = 0
	} // A queued frame may own a larger previous configuration allowance.
	reservation, err := HopBudget.Try(needed)
	return reservation, bounds, err
}

// CheckEncoded verifies the precomputed bound against the actual wire body.
// It is an invariant check; admission and reservation happen before allocation.
func CheckEncoded(msg messages.Base, data []byte, bounds envelope.Sizes) error {
	if msg.FileBearing() && (int64(len(data)) > bounds.Encoded || int64(len(data)) > envelope.MessageLimit) {
		return fmt.Errorf("encoded file envelope exceeded its reserved bound")
	}
	return nil
}

// OutboundBounds lets collectors defer file phases before consuming their ready
// flag. It performs no encoding, allocation of file data, or network operation.
func OutboundBounds(client Client, msg messages.Base) (envelope.Sizes, error) {
	if client == nil {
		return envelope.Sizes{}, fmt.Errorf("file transfer client configuration unavailable")
	}
	padding, err := strconv.Atoi(client.Get("paddingmax"))
	if err != nil || padding < 0 {
		return envelope.Sizes{}, fmt.Errorf("invalid file transfer padding")
	}
	content, err := msg.ContentBound(0, padding)
	if err != nil {
		return envelope.Sizes{}, err
	}
	protocol := strings.ToLower(client.Get("protocol"))
	peer := strings.HasPrefix(protocol, "tcp") || strings.HasPrefix(protocol, "udp") || strings.HasPrefix(protocol, "smb")
	bounds, err := envelope.Bound(content, strings.Split(client.Get("transforms"), ","), peer)
	if err != nil {
		return envelope.Sizes{}, err
	}
	return bounds, nil
}

// OwnDelegate transfers an incoming read reservation to a queued opaque frame,
// reserving its next wrapping operation before admission to the queue. The read
// buffer must be discarded before shrinking; the decoded Payload is independent.
func OwnDelegate(ctx context.Context, client Client, delegate *messages.Delegate, read *envelope.Reservation) error {
	if !delegate.FileBearing() {
		read.Release()
		return nil
	}
	bounds, err := OutboundBounds(client, messages.Base{Type: messages.CHECKIN, Delegates: []messages.Delegate{*delegate}})
	if err != nil {
		read.Release()
		return err
	}
	if read == nil {
		read, err = HopBudget.Wait(ctx, bounds.Scratch)
	} else {
		err = read.Resize(ctx, bounds.Scratch)
	}
	if err != nil {
		read.Release()
		return err
	}
	delegate.Own(read)
	return nil
}

// OpaqueBounds reserves the next wrapping hop before a peer body is allocated.
func OpaqueBounds(client Client, size int64) (envelope.Sizes, error) {
	if client == nil {
		return envelope.Sizes{}, fmt.Errorf("file transfer client configuration unavailable")
	}
	padding, err := strconv.Atoi(client.Get("paddingmax"))
	if err != nil || padding < 0 {
		return envelope.Sizes{}, fmt.Errorf("invalid peer padding")
	}
	proto := strings.ToLower(client.Get("protocol"))
	peer := strings.HasPrefix(proto, "tcp") || strings.HasPrefix(proto, "udp") || strings.HasPrefix(proto, "smb")
	return envelope.Bound(size+32768+int64(padding), strings.Split(client.Get("transforms"), ","), peer)
}
