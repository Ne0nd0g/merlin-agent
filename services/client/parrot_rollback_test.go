/*
Merlin is a post-exploitation command and control framework.

This file is part of Merlin.
Copyright (C) 2026 Russel Van Tuyl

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
	"strings"
	"testing"
)

// TestParrotRollbackClearsOnlyParrot covers the fixed three-strike parrot policy: it restores the protocol client
// by clearing the parrot, never the JA3, and arms a recovery notice for the parrot task.
func TestParrotRollbackClearsOnlyParrot(t *testing.T) {
	r := &rollbackRepo{ja3: "kept"}
	s := &Service{ClientRepo: r}
	if err := s.SetParrotWithRollback("HelloChrome_Auto", "task-parrot"); err != nil {
		t.Fatal(err)
	}
	for n := 1; n <= 2; n++ {
		if changed, err := s.JA3SendFailed(0, n); err != nil || changed {
			t.Fatalf("parrot rolled back early at failure %d: %v %v", n, changed, err)
		}
	}
	if changed, err := s.JA3SendFailed(0, 3); err != nil || !changed {
		t.Fatalf("parrot did not roll back at the third failure: %v %v", changed, err)
	}
	if r.parrot != "" {
		t.Fatalf("rollback did not clear the parrot, got %q", r.parrot)
	}
	if r.ja3 != "kept" {
		t.Fatalf("parrot rollback disturbed the JA3, got %q", r.ja3)
	}
	if !s.JA3RecoveryPending() || s.JA3RecoveryTaskID() != "task-parrot" {
		t.Fatal("parrot rollback did not arm the recovery notice on the parrot task")
	}
	if msg := s.RecoveryMessage(); !strings.Contains(strings.ToLower(msg), "parrot") || strings.Contains(msg, "JA3") {
		t.Fatalf("recovery message does not report a parrot rollback: %q", msg)
	}
}

// TestParrotRollbackHonorsMaxRetry covers the "or at maxretry if that is lower" clause.
func TestParrotRollbackHonorsMaxRetry(t *testing.T) {
	r := &rollbackRepo{}
	s := &Service{ClientRepo: r}
	if err := s.SetParrotWithRollback("HelloChrome_Auto", "task-parrot"); err != nil {
		t.Fatal(err)
	}
	if changed, err := s.JA3SendFailed(2, 1); err != nil || changed {
		t.Fatal("parrot rolled back before maxretry")
	}
	if changed, err := s.JA3SendFailed(2, 2); err != nil || !changed {
		t.Fatal("parrot did not roll back as maxretry was reached")
	}
}

// TestEmptyParrotDisarmsOnlyParrotPolicy covers "an empty name disarms a parrot's policy, but not a JA3's".
func TestEmptyParrotDisarmsOnlyParrotPolicy(t *testing.T) {
	t.Run("empty parrot disarms a parrot policy", func(t *testing.T) {
		s := &Service{ClientRepo: &rollbackRepo{}}
		if err := s.SetParrotWithRollback("HelloChrome_Auto", "task-parrot"); err != nil {
			t.Fatal(err)
		}
		if err := s.SetParrotWithRollback("", ""); err != nil {
			t.Fatal(err)
		}
		if changed, err := s.JA3SendFailed(0, 1); err != nil || changed {
			t.Fatal("a disarmed parrot policy still rolled back")
		}
	})
	t.Run("empty parrot leaves a JA3 policy armed", func(t *testing.T) {
		r := &rollbackRepo{}
		s := &Service{ClientRepo: r}
		if err := s.SetJA3WithRollback("signature", 2, "task-ja3"); err != nil {
			t.Fatal(err)
		}
		if err := s.SetParrotWithRollback("", ""); err != nil {
			t.Fatal(err)
		}
		if changed, err := s.JA3SendFailed(0, 1); err != nil || changed {
			t.Fatal("JA3 policy fired early after an empty parrot")
		}
		if changed, err := s.JA3SendFailed(0, 2); err != nil || !changed {
			t.Fatal("empty parrot wrongly disarmed the JA3 policy")
		}
		if r.ja3 != "" {
			t.Fatalf("JA3 rollback did not clear the JA3, got %q", r.ja3)
		}
	})
}

// TestLatestCommandOwnsRollbackPolicy covers "the latest ja3 or parrot command owns the policy".
func TestLatestCommandOwnsRollbackPolicy(t *testing.T) {
	t.Run("a parrot command takes the policy from a JA3", func(t *testing.T) {
		r := &rollbackRepo{}
		s := &Service{ClientRepo: r}
		if err := s.SetJA3WithRollback("signature", 3, "task-ja3"); err != nil {
			t.Fatal(err)
		}
		if err := s.SetParrotWithRollback("HelloChrome_Auto", "task-parrot"); err != nil {
			t.Fatal(err)
		}
		// The parrot policy owns the rollback now, with its fixed count of three.
		for n := 1; n <= 2; n++ {
			if changed, err := s.JA3SendFailed(0, n); err != nil || changed {
				t.Fatalf("the parrot policy rolled back early at failure %d: %v %v", n, changed, err)
			}
		}
		if changed, err := s.JA3SendFailed(0, 3); err != nil || !changed {
			t.Fatalf("the parrot policy did not fire at its third failure: %v %v", changed, err)
		}
		if r.parrot != "" || r.ja3 != "signature" {
			t.Fatalf("the parrot policy did not own the rollback: parrot=%q ja3=%q", r.parrot, r.ja3)
		}
		if s.JA3RecoveryTaskID() != "task-parrot" {
			t.Fatal("the recovery task is not the latest parrot task")
		}
	})
	t.Run("a JA3 command takes the policy from a parrot", func(t *testing.T) {
		r := &rollbackRepo{}
		s := &Service{ClientRepo: r}
		if err := s.SetParrotWithRollback("HelloChrome_Auto", "task-parrot"); err != nil {
			t.Fatal(err)
		}
		if err := s.SetJA3WithRollback("signature", 1, "task-ja3"); err != nil {
			t.Fatal(err)
		}
		if changed, err := s.JA3SendFailed(0, 1); err != nil || !changed {
			t.Fatalf("the JA3 policy did not take over: %v %v", changed, err)
		}
		if r.ja3 != "" || r.parrot != "HelloChrome_Auto" {
			t.Fatalf("the JA3 policy did not own the rollback: ja3=%q parrot=%q", r.ja3, r.parrot)
		}
	})
}

// TestUnknownParrotKeepsPolicy covers "an unknown name changes nothing".
func TestUnknownParrotKeepsPolicy(t *testing.T) {
	r := &rollbackRepo{}
	s := &Service{ClientRepo: r}
	if err := s.SetParrotWithRollback("HelloChrome_Auto", "task-good"); err != nil {
		t.Fatal(err)
	}
	r.parrotErr = errors.New("unable to convert parrot string")
	if err := s.SetParrotWithRollback("NotABrowser", "task-bad"); err == nil {
		t.Fatal("an unknown parrot was accepted")
	}
	r.parrotErr = nil
	if s.JA3RecoveryTaskID() != "task-good" {
		t.Fatal("the rejected parrot replaced the pending task ID")
	}
	for n := 1; n <= 2; n++ {
		if changed, err := s.JA3SendFailed(0, n); err != nil || changed {
			t.Fatalf("the armed parrot policy was lost at failure %d: %v %v", n, changed, err)
		}
	}
	if changed, err := s.JA3SendFailed(0, 3); err != nil || !changed {
		t.Fatal("the armed parrot policy did not fire after a rejected command")
	}
}
