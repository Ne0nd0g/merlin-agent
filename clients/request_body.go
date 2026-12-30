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
	"github.com/Ne0nd0g/merlin-message/envelope"
	"io"
	"sync"
)

// RequestBody retains encoded ownership until the HTTP transport closes its
// request reader. Closing also drops the reader's reference to the byte slice.
type RequestBody struct {
	mu        sync.Mutex
	reader    io.ReadCloser
	ownership *requestOwnership
}

// OwnRequestBody moves an existing reader and reservation to the transport.
func OwnRequestBody(reader io.ReadCloser, reservation *envelope.Reservation) *RequestBody {
	return &RequestBody{reader: reader, ownership: &requestOwnership{refs: 1, reservation: reservation}}
}

// Read forwards bytes without copying retained encoded storage.
func (b *RequestBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.reader == nil {
		return 0, io.EOF
	}
	return b.reader.Read(p)
}

// Close releases ownership after the transport's last read, including failure.
func (b *RequestBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.reader == nil {
		return nil
	}
	err := b.reader.Close()
	b.reader = nil
	b.ownership.release()
	return err
}

// requestOwnership counts readers and the redirect factory sharing one immutable
// encoded byte slice. The transport may close its request reader asynchronously.
type requestOwnership struct {
	mu          sync.Mutex
	refs        int
	reservation *envelope.Reservation
}

func (o *requestOwnership) retain() { o.mu.Lock(); o.refs++; o.mu.Unlock() }
func (o *requestOwnership) release() {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.refs--
	if o.refs == 0 {
		o.reservation.Release()
	}
}

// Hold keeps a shared redirect factory accounted until Client.Do has finished.
func (b *RequestBody) Hold() func() {
	b.ownership.retain()
	var once sync.Once
	return func() { once.Do(b.ownership.release) }
}

// Fork attaches another request reader to the same encoded backing storage.
func (b *RequestBody) Fork(reader io.ReadCloser) *RequestBody {
	b.ownership.retain()
	return &RequestBody{reader: reader, ownership: b.ownership}
}
