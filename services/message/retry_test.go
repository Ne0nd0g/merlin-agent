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

package message

import (
	"github.com/Ne0nd0g/merlin-agent/v2/clients"
	clientMemory "github.com/Ne0nd0g/merlin-agent/v2/clients/memory"
	clientService "github.com/Ne0nd0g/merlin-agent/v2/services/client"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"reflect"
	"testing"

	messages "github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/jobs"
	"github.com/google/uuid"
)

func TestStoredMessageIsNextPeriodicCheckIn(t *testing.T) {
	id := uuid.New()
	s := &Service{Agent: id}
	want := messages.Base{ID: id, Type: messages.JOBS, Payload: []jobs.Job{{AgentID: id, Type: jobs.RESULT, Payload: jobs.Results{Stdout: "once"}}}}
	s.Store(want)
	got := s.Check()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("failed send was not replayed: got %#v, want %#v", got, want)
	}
	if len(out) != 0 {
		t.Fatal("replayed message was left queued for a duplicate send")
	}
}

func TestMythicJA3RecoveryUsesOriginalTaskIDOnce(t *testing.T) {
	id := uuid.New()
	s := &Service{Agent: id}
	notice := "JA3 rollback: active JA3 cleared; protocol client restored"
	s.QueueRecovery("task-ja3", notice)
	msg := <-out
	if msg.Type != messages.JOBS || msg.ID != id {
		t.Fatal("recovery did not use job response path")
	}
	list, ok := msg.Payload.([]jobs.Job)
	if !ok || len(list) != 1 || list[0].ID != "task-ja3" || list[0].AgentID != id || list[0].Type != jobs.RESULT {
		t.Fatalf("recovery task response: %#v", msg.Payload)
	}
	if result, ok := list[0].Payload.(jobs.Results); !ok || result.Stdout != notice {
		t.Fatalf("recovery result = %#v, want the notice %q", list[0].Payload, notice)
	}
	if len(out) != 0 {
		t.Fatal("recovery response was queued more than once")
	}
}

type retryClient struct{ clients.Client }

func (retryClient) Get(key string) string {
	switch key {
	case "paddingmax":
		return "0"
	case "protocol":
		return "http"
	case "transforms":
		return "jwe,gob-base"
	}
	return ""
}

// Scheduling uses real local ownership and queues; transport send is represented
// only by releasing the selected immutable buffer after the assertion.
func TestBlockedRetryAllowsReservedPeerThrough(t *testing.T) {
	for _, negative := range []bool{false, true} {
		t.Run(map[bool]string{false: "periodic", true: "negative-wait"}[negative], func(t *testing.T) {
			clients.HopBudget = envelope.Budget{}
			repo := &clientMemory.Repository{}
			repo.Add(retryClient{})
			s := &Service{Agent: uuid.New(), ClientService: &clientService.Service{ClientRepo: repo}}
			retryOwner, err := clients.HopBudget.Try(512 << 10)
			if err != nil {
				t.Fatal(err)
			}
			retry := messages.Delegate{Agent: uuid.New(), FileTransfer: true, Payload: make([]byte, 512<<10)}
			retry.Own(retryOwner)
			s.Retry(messages.Base{ID: s.Agent, Type: messages.CHECKIN, Delegates: []messages.Delegate{retry}})
			queuedOwner, err := clients.HopBudget.Try(envelope.RetainedLimit - (512 << 10))
			if err != nil {
				t.Fatal(err)
			}
			queued := messages.Delegate{Agent: uuid.New(), FileTransfer: true, Payload: make([]byte, 512<<10)}
			queued.Own(queuedOwner)
			out <- messages.Base{ID: s.Agent, Type: messages.CHECKIN, Delegates: []messages.Delegate{queued}}
			var selected messages.Base
			if negative {
				selected = s.Get()
			} else {
				selected = s.Check()
			}
			if len(selected.Delegates) != 1 || selected.Delegates[0].Agent != queued.Agent {
				t.Fatal("blocked retry starved reserved peer")
			}
			selected.Release()
			if negative {
				selected = s.Get()
			} else {
				selected = s.Check()
			}
			if len(selected.Delegates) != 1 || selected.Delegates[0].Agent != retry.Agent {
				t.Fatal("retry was lost")
			}
			selected.Release()
			if used, peak := clients.HopBudget.Usage(); used != 0 || peak > envelope.RetainedLimit {
				t.Fatal(used, peak)
			}
		})
	}
}
