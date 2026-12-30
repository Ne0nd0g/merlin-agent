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

package job

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Ne0nd0g/merlin-agent/v2/clients"
	clientService "github.com/Ne0nd0g/merlin-agent/v2/services/client"
	transfers "github.com/Ne0nd0g/merlin-agent/v2/services/transfer"
	wire "github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/google/uuid"
)

type negativeWaitClient struct{ clients.Client }

func (negativeWaitClient) Get(key string) string {
	switch key {
	case "paddingmax":
		return "0"
	case "protocol":
		return "udp-bind"
	case "transforms":
		return "jwe,gob-base"
	}
	return ""
}

// An ordinary negative-wait collector must not buffer a transfer phase while
// the transport is sending an older one. The message collector samples the
// current phase directly when it is ready for another send.
func TestNegativeWaitGetDoesNotQueueTransfer(t *testing.T) {
	id := uuid.New()
	clientService.NewClientService().Add(negativeWaitClient{})
	source := filepath.Join(t.TempDir(), "source")
	if err := os.WriteFile(source, make([]byte, 2048), 0600); err != nil {
		t.Fatal(err)
	}
	files := transfers.NewService(id)
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := files.Shutdown(ctx); err != nil {
			t.Error(err)
		}
	}()
	begin := wire.Transfer{Protocol: wire.TransferProtocol, TransferID: uuid.New(), Direction: wire.Download, Phase: wire.TransferBegin, Source: source, TotalSize: -1, ChunkSize: 1024}
	if err := files.Handle(wire.Job{AgentID: id, ID: "download", Token: uuid.New(), Type: wire.TRANSFER, Payload: begin}); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(3 * time.Second)
	for len(files.Outbound()) == 0 {
		select {
		case <-deadline:
			t.Fatal("transfer did not become ready")
		case <-time.After(time.Millisecond):
		}
	}
	jobs := &Service{Agent: id}
	result := make(chan []wire.Job, 1)
	go func() { result <- jobs.Get() }()
	select {
	case got := <-result:
		t.Fatalf("collector buffered transfer before send: %#v", got)
	case <-time.After(100 * time.Millisecond):
	}
	jobs.AddResult(id, "ordinary", "")
	select {
	case got := <-result:
		if len(got) != 1 || got[0].Type != wire.RESULT || got[0].Payload.(wire.Results).Stdout != "ordinary" {
			t.Fatalf("ordinary result = %#v", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ordinary result was not collected")
	}
}
