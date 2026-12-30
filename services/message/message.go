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

// Package message is a service to process and return Agent Base messages
package message

import (
	// Standard
	"errors"
	"fmt"
	"github.com/Ne0nd0g/merlin-agent/v2/clients"
	transfers "github.com/Ne0nd0g/merlin-agent/v2/services/transfer"
	"github.com/Ne0nd0g/merlin-message/envelope"
	"sync"

	// 3rd Party
	"github.com/google/uuid"

	// Merlin
	"github.com/Ne0nd0g/merlin-message"
	"github.com/Ne0nd0g/merlin-message/jobs"

	// Internal
	"github.com/Ne0nd0g/merlin-agent/v2/cli"
	"github.com/Ne0nd0g/merlin-agent/v2/services/client"
	"github.com/Ne0nd0g/merlin-agent/v2/services/job"
	"github.com/Ne0nd0g/merlin-agent/v2/services/p2p"
)

// Service is the structure used to interact with message objects
type Service struct {
	retryMu       sync.Mutex
	retries       []messages.Base
	collectionMu  sync.Mutex
	peerTurn      bool
	Agent         uuid.UUID
	ClientService *client.Service
	P2PService    *p2p.Service
	JobService    *job.Service
}

// memoryService is an in-memory instantiation of the message service
var memoryService *Service

// out is a channel of outgoing Base messages for the agent to send back to the server
var out = make(chan messages.Base, 100)

// NewMessageService is the factory to create a new service for handling base messages
func NewMessageService(agent uuid.UUID) *Service {
	if memoryService == nil {
		memoryService = &Service{
			Agent:         agent,
			ClientService: client.NewClientService(),
			P2PService:    p2p.NewP2PService(),
			JobService:    job.NewJobService(agent),
		}
	}
	return memoryService
}

// Check does not block but looks to see if there are any jobs or delegates that need to be returned to the Merlin server
func (s *Service) Check() (msg messages.Base) {
	cli.Message(cli.DEBUG, "services/message.Check(): entering into function")
	// Ready retries run first; a blocked file retry leaves queued peers eligible.
	if retry, ok := s.readyRetry(); ok {
		return retry
	}
	select {
	case msg = <-out:
		return
	default:
	}
	s.collectionMu.Lock()
	defer s.collectionMu.Unlock()
	msg.ID = s.Agent
	msg.Type = messages.CHECKIN
	// Separate local output and opaque peer frames, alternating when both are
	// ready. Large ordinary output never gets a file chunk piggybacked onto it.
	if s.peerTurn {
		if delegates := s.P2PService.Check(); len(delegates) > 0 {
			msg.Delegates = delegates
			s.peerTurn = false
			return msg
		}
	}
	if ready := s.JobService.Check(); len(ready) > 0 {
		msg.Type = messages.JOBS
		msg.Payload = ready
		s.peerTurn = true
		return msg
	}
	msg.Delegates = s.P2PService.Check()
	s.peerTurn = false
	cli.Message(cli.DEBUG, fmt.Sprintf("services/message.Check(): leaving function with %+v", msg))
	return
}

// Get blocks until there is a return base message to send back to the Merlin server
func (s *Service) Get() (msg messages.Base) {
	cli.Message(cli.DEBUG, "services/message.Get(): entering into function")
	for {
		changed := clients.HopBudget.Changes()
		if retry, ok := s.readyRetry(); ok {
			return retry
		}
		select {
		case msg = <-out:
			return msg
		case <-transfers.NewService(s.Agent).Wake():
			if ready := s.JobService.Check(); len(ready) > 0 {
				return messages.Base{ID: s.Agent, Type: messages.JOBS, Payload: ready}
			}
		case <-changed:
		}
	}
}

// GetDelegates blocks waiting for a delegate message that needs to be returned to the Merlin server and adds it to the
// out channel as a Base message type of CHECKIN because it will not be aggregated with other return message types.
// Used when the Agent doesn't sleep and only communicates when there is a message to send
func (s *Service) GetDelegates() {
	cli.Message(cli.DEBUG, "services/message.getDelegates(): entering into function")
	defer cli.Message(cli.DEBUG, "services/message.getDelegates(): leaving function")
	for {
		msg := messages.Base{
			ID:      s.Agent,
			Type:    messages.CHECKIN,
			Payload: nil,
		}
		msg.Delegates = s.P2PService.GetDelegates()
		out <- msg
	}
}

// GetJobs blocks waiting for a return job to exist, adds it to a Base message, and adds it to the out channel.
// Used when the Agent doesn't sleep and only communicates when there is a message to send
func (s *Service) GetJobs() {
	cli.Message(cli.DEBUG, "services/message.getJobs(): entering into function")
	defer cli.Message(cli.DEBUG, "services/message.getJobs(): leaving function")
	for {
		msg := messages.Base{
			ID:   s.Agent,
			Type: messages.JOBS,
		}
		msg.Payload = s.JobService.Get()
		cli.Message(cli.DEBUG, fmt.Sprintf("services/message.getJobs(): added message Base to outgoing message channel: %+v\n", msg))
		out <- msg
	}
}

// Handle processes incoming Base messages for this Agent
func (s *Service) Handle(msg messages.Base) (err error) {
	cli.Message(cli.DEBUG, fmt.Sprintf("services/messages.Handle(): Entering into function with: %+v", msg))
	defer cli.Message(cli.DEBUG, fmt.Sprintf("services/messages.Handle(): Leaving function with error: %+v", err))
	cli.Message(cli.SUCCESS, fmt.Sprintf("%s message type received!", msg.Type))

	if msg.ID != s.Agent {
		msg.Release()
		return fmt.Errorf("message did not match this Agent")
	}

	switch msg.Type {
	case messages.IDLE:
		cli.Message(cli.NOTE, "Received idle command, doing nothing")
	case messages.JOBS:
		s.JobService.Handle(msg.Payload.([]jobs.Job))
	case messages.OPAQUE:
		err = s.ClientService.Authenticate(msg)
		if err != nil {
			s.JobService.AddResult(s.Agent, "", err.Error())
			return
		}
	case messages.CHECKIN:
		// Used when the Agent needs to force a checkin with the server by creating and sending a Checkin message
		out <- msg
	default:
		stdErr := fmt.Sprintf("%s is not a valid message type", msg.Type)
		s.JobService.AddResult(s.Agent, "", stdErr)
	}

	// If there are any Delegate messages, send them to the Handler.
	if len(msg.Delegates) > 0 {
		if msg.FileBearing() {
			// A UDP file frame can take longer to forward than the parent's
			// check-in interval. Finish it before collecting another response
			// so duplicate phases cannot queue behind the same peer link.
			s.P2PService.Handle(msg.Delegates)
		} else {
			go s.P2PService.Handle(msg.Delegates)
		}
	}
	return
}

// Store adds a Base message to the out channel to be sent back to the Merlin server
// Used when there is an error sending a message, and it needs to be preserved
func (s *Service) Store(msg messages.Base) { s.store(msg, false) }

// Retry retains a failed-send message outside the event channel. File retries
// cannot prevent another peer with a reserved send allowance from making progress.
func (s *Service) Retry(msg messages.Base) { s.store(msg, true) }

func (s *Service) store(msg messages.Base, retry bool) {
	cli.Message(cli.DEBUG, fmt.Sprintf("services/messages.Store(): Entering into function with: %+v", msg))
	defer cli.Message(cli.DEBUG, "services/messages.Store(): Leaving function...")
	if list, ok := msg.Payload.([]jobs.Job); ok {
		ordinary := make([]jobs.Job, 0, len(list))
		var retry []string
		for _, j := range list {
			if j.Type == jobs.TRANSFER {
				retry = append(retry, j.ID)
			} else {
				ordinary = append(ordinary, j)
			}
		}
		if len(retry) > 0 {
			transfers.NewService(s.Agent).Retry(retry)
			msg.Payload = ordinary
			if len(ordinary) == 0 {
				msg.Type = messages.CHECKIN
				msg.Payload = nil
				if len(msg.Delegates) == 0 {
					return
				}
			}
		}
	}
	if retry {
		s.retryMu.Lock()
		s.retries = append(s.retries, msg)
		s.retryMu.Unlock()
	} else {
		out <- msg
	}
}

// QueueRecovery sends one late result through Mythic's existing task response path. The stdout names the command
// that fired the rollback (a JA3 signature or a parrot), so the result lands on the task that set it.
func (s *Service) QueueRecovery(taskID, stdout string) {
	if taskID == "" {
		return
	}
	s.Store(messages.Base{
		ID:   s.Agent,
		Type: messages.JOBS,
		Payload: []jobs.Job{{
			ID: taskID, AgentID: s.Agent, Type: jobs.RESULT,
			Payload: jobs.Results{Stdout: stdout},
		}},
	})
}

// readyRetry probes capacity without holding any transport or repository lock.
func (s *Service) readyRetry() (messages.Base, bool) {
	s.retryMu.Lock()
	defer s.retryMu.Unlock()
	for i, msg := range s.retries {
		if msg.FileBearing() {
			owner, _, err := clients.ReserveOutbound(s.ClientService.Get(), msg)
			if errors.Is(err, envelope.ErrBusy) {
				continue
			}
			owner.Release()
		}
		s.retries = append(s.retries[:i], s.retries[i+1:]...)
		return msg, true
	}
	return messages.Base{}, false
}
