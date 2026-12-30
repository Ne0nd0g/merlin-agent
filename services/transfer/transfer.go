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

// Package transfer owns one bounded standalone file transfer at a time. Local
// workers prepare I/O; only the existing message scheduler sends their phases.
package transfer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"github.com/Ne0nd0g/merlin-agent/v2/clients"
	"github.com/Ne0nd0g/merlin-agent/v2/commands"
	clientService "github.com/Ne0nd0g/merlin-agent/v2/services/client"
	messages "github.com/Ne0nd0g/merlin-message"
	wire "github.com/Ne0nd0g/merlin-message/jobs"
	engine "github.com/Ne0nd0g/merlin-message/transfer"
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Service owns transfer metadata and a single coalescing wake-up notification.
type Service struct {
	collectFit func([]wire.Job) error
	cursor     string
	fit        func(wire.Transfer) error
	closing    bool
	workers    sync.WaitGroup
	mu         sync.Mutex
	agent      uuid.UUID
	entries    map[string]*entry
	active     string
	wake       chan struct{}
}

// receivedPhase remembers the exact input behind a ready reply without retaining
// a second raw chunk. Replaying it must not start a worker that hides that reply.
type receivedPhase struct {
	frame    wire.Transfer     // frame.Data is nil; metadata and final digest are bounded.
	dataSize int               // dataSize preserves the exact raw length without its backing bytes.
	dataHash [sha256.Size]byte // dataHash identifies duplicate bytes without retaining a chunk.
}

// rememberPhase retains bounded metadata and the identity of completed input.
func rememberPhase(f wire.Transfer) *receivedPhase {
	r := &receivedPhase{frame: f, dataSize: len(f.Data), dataHash: sha256.Sum256(f.Data)}
	r.frame.Data = nil
	r.frame.Digest = append([]byte(nil), f.Digest...)
	return r
}

// matches compares the complete validated phase, including duplicate chunk bytes.
func (r *receivedPhase) matches(f wire.Transfer) bool {
	if r == nil {
		return false
	}
	a := r.frame
	return a.Protocol == f.Protocol && a.TransferID == f.TransferID &&
		a.Direction == f.Direction && a.Phase == f.Phase &&
		a.Source == f.Source && a.Destination == f.Destination &&
		a.TotalSize == f.TotalSize && a.ChunkSize == f.ChunkSize &&
		a.Offset == f.Offset && a.State == f.State &&
		a.Error == f.Error && a.CleanupError == f.CleanupError &&
		bytes.Equal(a.Digest, f.Digest) && r.dataSize == len(f.Data) &&
		r.dataHash == sha256.Sum256(f.Data)
}

type entry struct {
	processed     *receivedPhase // processed identifies the phase that produced pending.
	commitGate    engine.CommitGate
	started       bool
	generatedPath string
	generatedInfo os.FileInfo
	job           wire.Job
	begin         wire.Transfer
	sender        *engine.Sender
	receiver      *engine.Receiver
	pending       *wire.Transfer
	busy          bool
	canceled      bool
	terminal      bool
	needed        bool
	ctx           context.Context
	cancel        context.CancelFunc
}

var singleton struct {
	sync.Once
	service *Service
}

// NewService returns this Agent's process-local transfer owner.
func NewService(id uuid.UUID) *Service {
	singleton.Do(func() {
		singleton.service = &Service{collectFit: func(list []wire.Job) error {
			_, err := clients.OutboundBounds(clientService.NewClientService().Get(), messages.Base{Type: messages.JOBS, Payload: list})
			return err
		}, fit: func(frame wire.Transfer) error {
			_, err := clients.TransferBounds(clientService.NewClientService().Get(), frame)
			return err
		}, agent: id, entries: map[string]*entry{}, wake: make(chan struct{}, 1)}
	})
	return singleton.service
}

// Wake is consumed by the existing negative-wait job collector. Notifications
// contain no payload and coalesce, so repeated phases cannot grow a data queue.
func (s *Service) Wake() <-chan struct{} { return s.wake }
func (s *Service) notify() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// fileContext binds and unwinds the thread-local Windows command access context.
// Every caller is an owned short-lived worker. If reversion fails, leave the
// thread locked so Go destroys it when the worker exits instead of reusing it.
func fileContext(fn func() error) (err error) {
	runtime.LockOSThread()
	defer func() {
		revert := commands.TearDown()
		err = errors.Join(err, revert)
		if revert == nil {
			runtime.UnlockOSThread()
		}
	}()
	if err = commands.Setup(); err != nil {
		return err
	}
	return fn()
}

func receipt(begin wire.Transfer, state string, err error) wire.Transfer {
	f := begin
	f.Source = ""
	f.Destination = ""
	f.Data = nil
	f.Digest = nil
	f.Phase = wire.TransferResult
	f.State = state
	if err != nil {
		f.Error = err.Error()
		if len(f.Error) > 4096 {
			f.Error = f.Error[:4096]
		}
	}
	return f
}

// Handle validates the job binding before starting local I/O. At most one worker
// and one raw chunk exist for the active entry; duplicates received while that
// worker is busy are left for normal protocol replay instead of queued.
func (s *Service) Handle(job wire.Job) error {
	f, ok := job.Payload.(wire.Transfer)
	if !ok {
		return fmt.Errorf("invalid transfer payload")
	}
	if job.AgentID != s.agent || job.ID == "" || job.Token == uuid.Nil || job.Type != wire.TRANSFER {
		return fmt.Errorf("invalid transfer job binding")
	}
	if err := f.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		return fmt.Errorf("agent is shutting down")
	}
	t := s.entries[job.ID]
	if t == nil {
		if f.Phase != wire.TransferBegin {
			s.mu.Unlock()
			return fmt.Errorf("unknown transfer job")
		}
		t = &entry{job: job, begin: f}
		t.job.Payload = nil
		t.ctx, t.cancel = context.WithCancel(context.Background())
		s.entries[job.ID] = t
		if s.active != "" {
			failed := receipt(f, "Failed", fmt.Errorf("agent already has an active file transfer"))
			t.pending = &failed
			t.terminal = true
			t.needed = true
			s.mu.Unlock()
			s.notify()
			return nil
		}
		s.active = job.ID
	} else if t.job.Token != job.Token || t.begin.TransferID != f.TransferID || t.begin.Direction != f.Direction || (t.begin.ChunkSize != f.ChunkSize && (t.generatedPath == "" || t.started || (f.Phase != wire.TransferBegin && f.Phase != wire.TransferCancel && f.Phase != wire.TransferResult))) {
		s.mu.Unlock()
		return fmt.Errorf("transfer binding changed")
	}
	if t.begin.TotalSize >= 0 && f.TotalSize >= 0 && t.begin.TotalSize != f.TotalSize {
		s.mu.Unlock()
		return fmt.Errorf("transfer total changed")
	}
	if t.started && f.Phase == wire.TransferBegin && (t.begin.Source != f.Source || t.begin.Destination != f.Destination) {
		s.mu.Unlock()
		return fmt.Errorf("transfer paths changed")
	}
	if t.generatedPath != "" && !t.started {
		t.begin.ChunkSize = f.ChunkSize
	}
	if t.terminal {
		t.needed = true
		s.mu.Unlock()
		s.notify()
		return nil
	}
	if f.Phase == wire.TransferCancel {
		t.canceled = true
		t.commitGate.Cancel()
		t.cancel()
	}
	if t.busy {
		s.mu.Unlock()
		return nil
	}
	if t.pending != nil && t.processed.matches(f) {
		// The ready reply remains eligible for the ordinary collector. Restarting
		// duplicate work here would repeatedly make it busy before collection.
		t.needed = true
		s.mu.Unlock()
		s.notify()
		return nil
	}
	if t.generatedPath != "" && (f.Phase == wire.TransferBegin || f.Phase == wire.TransferAck) {
		if s.active != "" && s.active != t.job.ID {
			s.mu.Unlock()
			return nil
		}
		s.active = t.job.ID
	}
	t.busy = true
	t.started = true
	s.workers.Add(1)
	s.mu.Unlock()
	go s.process(t, f)
	return nil
}

func (s *Service) process(t *entry, f wire.Transfer) {
	defer s.workers.Done()
	var out wire.Transfer
	err := fileContext(func() error {
		s.mu.Lock()
		canceled := t.canceled
		s.mu.Unlock()
		if canceled {
			if t.receiver != nil {
				out = t.receiver.Cancel()
			} else {
				var err error
				if t.sender != nil {
					err = t.sender.Cancel()
				}
				out = receipt(t.begin, "Canceled", nil)
				if err != nil {
					out.CleanupError = err.Error()
				}
			}
			return nil
		}
		if f.Phase == wire.TransferResult && f.State != "Complete" {
			out = f
			if t.sender != nil {
				if err := t.sender.Cancel(); err != nil {
					out.CleanupError = err.Error()
				}
			}
			if t.receiver != nil {
				result := t.receiver.Cancel()
				if result.State == "Complete" {
					out = result
				} else {
					out.CleanupError = result.CleanupError
				}
			}
			return nil
		}
		if s.fit != nil {
			if err := s.fit(t.begin); err != nil {
				return err
			}
		}
		if t.sender == nil && t.receiver == nil {
			if f.Direction == wire.Upload {
				if f.TotalSize < 0 {
					return fmt.Errorf("upload size is unknown")
				}
				if err := engine.CheckSpace(filepath.Dir(f.Destination), f.TotalSize); err != nil {
					return err
				}
				dest, err := engine.NewFileDestination(f.Destination)
				if err != nil {
					return err
				}
				t.receiver, err = engine.NewReceiverWithGate(f, dest, &t.commitGate)
				if err != nil {
					_ = dest.Abort()
					return err
				}
			} else {
				sourcePath := f.Source
				begin := f
				if t.generatedPath != "" {
					sourcePath = t.generatedPath
					begin = t.begin
				}
				source, size, err := engine.OpenSource(t.ctx, sourcePath, os.TempDir())
				if err != nil {
					return err
				}
				if begin.TotalSize >= 0 && size != begin.TotalSize {
					_ = source.Close()
					return fmt.Errorf("generated source size changed")
				}
				begin.TotalSize = size
				s.mu.Lock()
				t.begin = begin
				s.mu.Unlock()
				t.sender, err = engine.NewSender(begin, source)
				if err != nil {
					_ = source.Close()
					return err
				}
				out, err = t.sender.Next()
				if err == nil && t.generatedPath != "" && f.Phase == wire.TransferAck {
					if err = t.sender.Handle(f); err == nil {
						out, err = t.sender.Next()
					}
				}
				return err
			}
		}
		if t.receiver != nil {
			var err error
			out, err = t.receiver.Handle(f)
			return err
		}
		if f.Phase != wire.TransferBegin {
			if err := t.sender.Handle(f); err != nil {
				return err
			}
		}
		var err error
		out, err = t.sender.Next()
		return err
	})
	// Cancellation may have arrived while opening/snapshotting or writing. Cleanup
	// stays on a bound worker and races with Commit only through the engine lock.
	s.mu.Lock()
	canceled := t.canceled
	s.mu.Unlock()
	if canceled && out.State != "Complete" {
		cleanupErr := fileContext(func() error {
			if t.receiver != nil {
				out = t.receiver.Cancel()
				return nil
			}
			if t.sender != nil {
				return t.sender.Cancel()
			}
			return nil
		})
		if t.receiver == nil {
			out = receipt(t.begin, "Canceled", nil)
			if cleanupErr != nil {
				out.CleanupError = cleanupErr.Error()
			}
		}
		err = nil
	}
	if err != nil {
		out = receipt(t.begin, "Failed", err)
		cleanupErr := fileContext(func() error {
			if t.receiver != nil {
				r := t.receiver.Cancel()
				if r.State == "Complete" {
					out = r
				}
				if r.CleanupError != "" {
					return errors.New(r.CleanupError)
				}
			}
			if t.sender != nil {
				return t.sender.Cancel()
			}
			return nil
		})
		if cleanupErr != nil {
			out.CleanupError = cleanupErr.Error()
		}
	}
	if out.Phase == wire.TransferResult && t.generatedPath != "" {
		cleanupErr := fileContext(func() error {
			current, err := os.Lstat(t.generatedPath)
			if os.IsNotExist(err) {
				return nil
			}
			if err != nil {
				return err
			}
			if !os.SameFile(current, t.generatedInfo) {
				return fmt.Errorf("generated source substituted; cleanup unconfirmed")
			}
			return os.Remove(t.generatedPath)
		})
		if cleanupErr != nil {
			out.CleanupError = cleanupErr.Error()
		}
	}
	s.mu.Lock()
	t.processed = rememberPhase(f)
	t.pending = &out
	t.needed = true
	t.busy = false
	if out.Phase == wire.TransferResult {
		t.terminal = true
		t.commitGate.Cancel()
		t.cancel()
		if s.active == t.job.ID {
			s.active = ""
		}
	}
	s.mu.Unlock()
	s.notify()
}

// Outbound returns immutable pending frames at an ordinary scheduling boundary.
// Terminal receipts are sent on demand; active data is retained for replay.
func (s *Service) Outbound() []wire.Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result []wire.Job
	keys := make([]string, 0, len(s.entries))
	for id := range s.entries {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	start := sort.SearchStrings(keys, s.cursor)
	if start < len(keys) && keys[start] == s.cursor {
		start++
	}
	for i := 0; i < len(keys); i++ {
		id := keys[(start+i)%len(keys)]
		t := s.entries[id]
		if t.pending == nil || t.busy || (t.terminal && !t.needed) {
			continue
		}
		j := t.job
		j.Payload = *t.pending
		candidate := append(result, j)
		if s.collectFit != nil {
			if err := s.collectFit(candidate); err != nil {
				continue
			}
		}
		result = candidate
		t.needed = false
		s.cursor = id
	}
	return result
}

// Generated takes ownership of an existing producer file. It announces metadata
// before opening a sender; the server's acknowledgement grants admission. Queued
// descriptors contain no file bytes and the producer's collection is unchanged.
func (s *Service) Generated(job wire.Job, path, name string) error {
	var metadata os.FileInfo
	if err := fileContext(func() error { var err error; metadata, err = os.Stat(path); return err }); err != nil {
		return err
	}
	if !metadata.Mode().IsRegular() {
		return fmt.Errorf("generated result is not a regular file")
	}
	s.mu.Lock()
	pending := 0
	for _, t := range s.entries {
		if !t.terminal {
			pending++
		}
	}
	if s.closing || pending >= 33 || s.entries[job.ID] != nil {
		s.mu.Unlock()
		cleanup := fileContext(func() error {
			current, err := os.Lstat(path)
			if err != nil {
				return err
			}
			if !os.SameFile(current, metadata) {
				return fmt.Errorf("generated source substituted; cleanup unconfirmed")
			}
			return os.Remove(path)
		})
		return errors.Join(fmt.Errorf("generated file transfer queue is full or duplicated"), cleanup)
	}
	begin := wire.Transfer{Protocol: wire.TransferProtocol, TransferID: uuid.New(), Direction: wire.Download, Phase: wire.TransferBegin, Source: name, TotalSize: metadata.Size(), ChunkSize: wire.DefaultChunkSize}
	t := &entry{job: job, begin: begin, generatedPath: path, generatedInfo: metadata, pending: &begin, needed: true}
	t.job.Type = wire.TRANSFER
	t.job.Payload = nil
	t.ctx, t.cancel = context.WithCancel(context.Background())
	s.entries[job.ID] = t
	s.mu.Unlock()
	s.notify()
	return nil
}

// Shutdown cancels owned workers and attempts cleanup under their file access
// context. A blocked source open may outlive ctx; that cleanup is unconfirmed.
func (s *Service) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	for _, t := range s.entries {
		if t.terminal {
			continue
		}
		t.canceled = true
		t.commitGate.Cancel()
		t.cancel()
		if !t.busy {
			t.busy = true
			s.workers.Add(1)
			f := t.begin
			f.Phase = wire.TransferCancel
			f.Source = ""
			f.Destination = ""
			go s.process(t, f)
		}
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() { s.workers.Wait(); close(done) }()
	select {
	case <-ctx.Done():
		return fmt.Errorf("transfer shutdown cleanup unconfirmed: %w", ctx.Err())
	case <-done:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var result error
	for _, t := range s.entries {
		if t.pending != nil && t.pending.CleanupError != "" {
			result = errors.Join(result, errors.New(t.pending.CleanupError))
		}
	}
	return result
}

// Stop attempts bounded graceful cleanup before an existing process exit.
func Stop() error {
	if singleton.service == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return singleton.service.Shutdown(ctx)
}

// Retry makes metadata receipts eligible again after a failed ordinary send. Raw
// data stays only in the sender; stale job snapshots never enter the retry queue.
func (s *Service) Retry(ids []string) {
	s.mu.Lock()
	for _, id := range ids {
		if t := s.entries[id]; t != nil {
			t.needed = true
		}
	}
	s.mu.Unlock()
	s.notify()
}
