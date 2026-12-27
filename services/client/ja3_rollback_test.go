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

package client

import (
	"errors"
	"testing"

	"github.com/Ne0nd0g/merlin-agent/v2/clients"
)

type rollbackRepo struct {
	ja3       string
	parrot    string
	setErr    error
	parrotErr error
}

func (r *rollbackRepo) Add(clients.Client)  {}
func (r *rollbackRepo) Get() clients.Client { return nil }
func (r *rollbackRepo) SetJA3(value string) error {
	if r.setErr != nil {
		return r.setErr
	}
	r.ja3 = value
	return nil
}
func (r *rollbackRepo) SetListener(string) error { return nil }
func (r *rollbackRepo) SetPadding(string) error  { return nil }
func (r *rollbackRepo) SetParrot(value string) error {
	if r.parrotErr != nil {
		return r.parrotErr
	}
	r.parrot = value
	return nil
}

func TestJA3RollbackThresholdAndSuccess(t *testing.T) {
	r := &rollbackRepo{}
	s := &Service{ClientRepo: r}
	if err := s.SetJA3WithRollback("signature", 3, "task-1"); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.JA3SendFailed(0, 1); err != nil || changed {
		t.Fatalf("early rollback: %v %v", changed, err)
	}
	s.JA3SendSucceeded()
	for n := 1; n <= 2; n++ {
		if changed, err := s.JA3SendFailed(0, n); err != nil || changed {
			t.Fatalf("failure %d: %v %v", n, changed, err)
		}
	}
	if changed, err := s.JA3SendFailed(0, 3); err != nil || !changed {
		t.Fatalf("threshold: %v %v", changed, err)
	}
	if r.ja3 != "" || !s.JA3RecoveryPending() {
		t.Fatal("rollback did not clear JA3 and arm notice")
	}
	if s.JA3RecoveryTaskID() != "task-1" {
		t.Fatal("rollback lost its task ID")
	}
	s.JA3RecoveryReported()
	if s.JA3RecoveryPending() || s.JA3RecoveryTaskID() != "" {
		t.Fatal("recovery notice could be repeated")
	}
	if changed, err := s.JA3SendFailed(0, 4); err != nil || changed {
		t.Fatal("rollback repeated")
	}
}

func TestJA3RollbackAtMaxRetryAndDisabled(t *testing.T) {
	r := &rollbackRepo{}
	s := &Service{ClientRepo: r}
	if err := s.SetJA3WithRollback("signature", 3, "task-1"); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.JA3SendFailed(2, 1); err != nil || changed {
		t.Fatal("rollback happened before maxretry")
	}
	if changed, err := s.JA3SendFailed(2, 2); err != nil || !changed {
		t.Fatal("rollback did not precede maxretry exit")
	}
	if err := s.SetJA3WithRollback("signature", 0, "task-2"); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.JA3SendFailed(1, 1); err != nil || changed {
		t.Fatal("disabled rollback fired")
	}
}

func TestInvalidJA3DoesNotReplacePolicy(t *testing.T) {
	r := &rollbackRepo{}
	s := &Service{ClientRepo: r}
	if err := s.SetJA3WithRollback("old", 2, "task-old"); err != nil {
		t.Fatal(err)
	}
	r.setErr = errors.New("invalid")
	if err := s.SetJA3WithRollback("bad", 3, "task-bad"); err == nil {
		t.Fatal("invalid JA3 accepted")
	}
	if s.JA3RecoveryTaskID() != "task-old" {
		t.Fatal("invalid command replaced the pending task ID")
	}
	r.setErr = nil
	if changed, err := s.JA3SendFailed(0, 1); err != nil || changed {
		t.Fatal("old policy lost")
	}
	if changed, err := s.JA3SendFailed(0, 2); err != nil || !changed {
		t.Fatal("old policy did not fire")
	}
}

func TestLaterJA3CommandReplacesRecoveryTask(t *testing.T) {
	s := &Service{ClientRepo: &rollbackRepo{}}
	if err := s.SetJA3WithRollback("first", 1, "task-first"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetJA3WithRollback("second", 2, "task-second"); err != nil {
		t.Fatal(err)
	}
	if s.JA3RecoveryTaskID() != "task-second" {
		t.Fatal("old task ID remained active")
	}
	if err := s.SetJA3WithRollback("", 3, "task-clear"); err != nil {
		t.Fatal(err)
	}
	if s.JA3RecoveryTaskID() != "" {
		t.Fatal("empty JA3 kept a recovery task")
	}
}
