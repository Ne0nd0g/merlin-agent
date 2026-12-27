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

// Package client is a service to manager Merlin command and control communication clients
package client

import (
	"fmt"
	"sync"
	// Internal
	"github.com/Ne0nd0g/merlin-agent/v2/clients"
	"github.com/Ne0nd0g/merlin-agent/v2/clients/memory"
	"github.com/Ne0nd0g/merlin-message"
	"strings"
)

// Service is the structure used to interact with Client objects
type Service struct {
	ClientRepo       clients.Repository
	rollbackMu       sync.Mutex
	rollbackCount    int
	rollbackFailures int
	recoveryPending  bool
	rollbackTaskID   string
	rollbackKind     string // "ja3" or "parrot": which command owns the one-shot recovery policy
}

// memoryService is an in-memory instantiation of the client service
var memoryService *Service

// NewClientService is the factory to create a new service for working with Merlin C2 clients
func NewClientService() *Service {
	if memoryService == nil {
		memoryService = &Service{
			ClientRepo: withMemoryClientRepo(),
		}
	}
	return memoryService
}

// withMemoryClientRepo gets an in-memory Client repository structure and returns it
func withMemoryClientRepo() clients.Repository {
	return memory.NewRepository()
}

// Add saves the input Client into the repository
func (s *Service) Add(client clients.Client) {
	s.ClientRepo.Add(client)
}

// Authenticate initiates the Client's authentication function to authenticate this Agent to the Merlin server
// the input msg is used to pass authentication data when the authenticator requires multiple trips
func (s *Service) Authenticate(msg messages.Base) error {
	return s.ClientRepo.Get().Authenticate(msg)
}

// Connect instructs the Client to disconnect from its current server and connect to the new provided target
func (s *Service) Connect(addr string) (err error) {
	client := s.ClientRepo.Get()
	err = client.Set("addr", addr)
	return
}

// Get returns the Agent's current communication client from the repository
func (s *Service) Get() clients.Client {
	return s.ClientRepo.Get()
}

// Initial starts the Client's initialization route used to start a new connection with Merlin server
func (s *Service) Initial() error {
	return s.ClientRepo.Get().Initial()
}

// Listen executes a Client's protocol-specific function to listen for incoming messages and returns them
func (s *Service) Listen() ([]messages.Base, error) {
	return s.ClientRepo.Get().Listen()
}

// Reset resets the client's listener to its initial state to allow for a new connection
func (s *Service) Reset() (err error) {
	client := s.ClientRepo.Get()
	proto := client.Get("protocol")
	switch strings.ToLower(proto) {
	case "udp-bind":
		err = client.Set("bind", "")
	default:
		err = fmt.Errorf("services/client.Reset(): protocol %s not supported", proto)
	}
	return
}

// Send takes in a Base message and uses the Agent's Client to send it to the Merlin server or parent Agent
func (s *Service) Send(msg messages.Base) ([]messages.Base, error) {
	return s.ClientRepo.Get().Send(msg)
}

// SetJA3 updates the HTTP client's JA3 signature to the provided value
func (s *Service) SetJA3(ja3 string) error {
	return s.ClientRepo.SetJA3(ja3)
}

// SetJA3WithRollback applies an operator command and replaces its one-shot recovery policy.
func (s *Service) SetJA3WithRollback(ja3 string, count int, taskID string) error {
	s.rollbackMu.Lock()
	defer s.rollbackMu.Unlock()
	ja3 = strings.Trim(ja3, "\"'")
	if err := s.ClientRepo.SetJA3(ja3); err != nil {
		return err
	}
	s.rollbackCount = count
	s.rollbackFailures = 0
	s.recoveryPending = false
	s.rollbackTaskID = taskID
	s.rollbackKind = "ja3"
	if ja3 == "" {
		s.rollbackCount = 0
		s.rollbackTaskID = ""
	}
	return nil
}

// JA3SendFailed counts consecutive failed sends and restores the protocol client at the threshold.
func (s *Service) JA3SendFailed(maxRetry, failed int) (bool, error) {
	s.rollbackMu.Lock()
	defer s.rollbackMu.Unlock()
	if s.rollbackCount == 0 {
		return false, nil
	}
	s.rollbackFailures++
	if s.rollbackFailures < s.rollbackCount && (maxRetry == 0 || failed < maxRetry) {
		return false, nil
	}
	// Clear only the setting that armed the policy, so a parrot rollback leaves a JA3 alone and vice versa.
	var err error
	if s.rollbackKind == "parrot" {
		err = s.ClientRepo.SetParrot("")
	} else {
		err = s.ClientRepo.SetJA3("")
	}
	if err != nil {
		return false, err
	}
	s.rollbackCount = 0
	s.rollbackFailures = 0
	s.recoveryPending = true
	return true, nil
}

// JA3SendSucceeded clears the failure streak without changing the selected transport.
func (s *Service) JA3SendSucceeded() {
	s.rollbackMu.Lock()
	s.rollbackFailures = 0
	s.rollbackMu.Unlock()
}

// JA3RecoveryPending reports whether the selected client still owes a recovery notice.
func (s *Service) JA3RecoveryPending() bool {
	s.rollbackMu.Lock()
	defer s.rollbackMu.Unlock()
	return s.recoveryPending
}

// JA3RecoveryTaskID identifies the Mythic JA3 task that may receive a late recovery result.
func (s *Service) JA3RecoveryTaskID() string {
	s.rollbackMu.Lock()
	defer s.rollbackMu.Unlock()
	return s.rollbackTaskID
}

// JA3RecoveryReported marks the recovery update delivered.
func (s *Service) JA3RecoveryReported() {
	s.rollbackMu.Lock()
	s.recoveryPending = false
	s.rollbackTaskID = ""
	s.rollbackMu.Unlock()
}

// SetListener updates the listener ID used with peer-to-peer clients
func (s *Service) SetListener(listener string) error {
	return s.ClientRepo.SetListener(listener)
}

// SetPadding updates the maximum amount of random padding added to each Base message
func (s *Service) SetPadding(padding string) error {
	return s.ClientRepo.SetPadding(padding)
}

// SetParrotWithRollback applies an operator parrot command and replaces its one-shot recovery policy.
// A valid name arms the same send-failure rollback the JA3 command uses, with a fixed count of three. An unknown
// name is refused by the client and changes nothing, including an already armed policy. An empty name clears the
// parrot and disarms only a parrot policy; a JA3 policy stays armed.
func (s *Service) SetParrotWithRollback(parrot, taskID string) error {
	s.rollbackMu.Lock()
	defer s.rollbackMu.Unlock()
	parrot = strings.Trim(parrot, "\"'")
	if err := s.ClientRepo.SetParrot(parrot); err != nil {
		return err
	}
	if parrot == "" {
		if s.rollbackKind == "parrot" {
			s.rollbackCount = 0
			s.rollbackFailures = 0
			s.recoveryPending = false
			s.rollbackTaskID = ""
		}
		return nil
	}
	s.rollbackCount = 3
	s.rollbackFailures = 0
	s.recoveryPending = false
	s.rollbackTaskID = taskID
	s.rollbackKind = "parrot"
	return nil
}

// RecoveryMessage returns the operator-facing text for the pending rollback notice, naming the command that fired it.
func (s *Service) RecoveryMessage() string {
	s.rollbackMu.Lock()
	defer s.rollbackMu.Unlock()
	if s.rollbackKind == "parrot" {
		return "parrot rollback: active parrot cleared; protocol client restored"
	}
	return "JA3 rollback: active JA3 cleared; protocol client restored"
}

// Synchronous returns if the client doesn't sleep (synchronous) or if it does sleep (asynchronous)
func (s *Service) Synchronous() bool {
	return s.ClientRepo.Get().Synchronous()
}
