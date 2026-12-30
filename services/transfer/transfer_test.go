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

package transfer

import (
	"bytes"
	"context"
	wire "github.com/Ne0nd0g/merlin-message/jobs"
	engine "github.com/Ne0nd0g/merlin-message/transfer"
	"github.com/google/uuid"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func testService() *Service {
	return &Service{agent: uuid.New(), entries: map[string]*entry{}, wake: make(chan struct{}, 1)}
}
func phase(t *testing.T, s *Service) wire.Job {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case <-s.Wake():
			if jobs := s.Outbound(); len(jobs) > 0 {
				return jobs[0]
			}
		case <-deadline:
			t.Fatal("negative-wait collector was not awakened")
			return wire.Job{}
		}
	}
}
func binding(s *Service, f wire.Transfer) wire.Job {
	return wire.Job{AgentID: s.agent, ID: uuid.NewString(), Token: uuid.New(), Type: wire.TRANSFER, Payload: f}
}
func begin(direction wire.TransferDirection, source, dest string, size int64) wire.Transfer {
	return wire.Transfer{Protocol: wire.TransferProtocol, TransferID: uuid.New(), Direction: direction, Phase: wire.TransferBegin, Source: source, Destination: dest, TotalSize: size, ChunkSize: 1024}
}

func TestAgentUploadAndTerminalCancellation(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	data := bytes.Repeat([]byte{0, 255, 4, 12}, 700)
	sourcePath := filepath.Join(dir, "source")
	destination := filepath.Join(dir, "destination")
	_ = os.WriteFile(sourcePath, data, 0600)
	_ = os.WriteFile(destination, []byte("sentinel"), 0640)
	src, size, err := engine.OpenSource(context.Background(), sourcePath, dir)
	if err != nil {
		t.Fatal(err)
	}
	f := begin(wire.Upload, sourcePath, destination, size)
	job := binding(s, f)
	sender, err := engine.NewSender(f, src)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		outgoing, err := sender.Next()
		if err != nil {
			t.Fatal(err)
		}
		job.Payload = outgoing
		if err = s.Handle(job); err != nil {
			t.Fatal(err)
		}
		response := phase(t, s).Payload.(wire.Transfer)
		if err = sender.Handle(response); err != nil {
			t.Fatal(err)
		}
		if response.Phase == wire.TransferResult {
			if response.State != "Complete" {
				t.Fatal(response.Error)
			}
			break
		}
	}
	got, _ := os.ReadFile(destination)
	if !bytes.Equal(got, data) {
		t.Fatal("Agent destination differs")
	}
	cancel := f
	cancel.Source = ""
	cancel.Destination = ""
	cancel.Phase = wire.TransferCancel
	job.Payload = cancel
	if err = s.Handle(job); err != nil {
		t.Fatal(err)
	}
	if result := phase(t, s).Payload.(wire.Transfer); result.State != "Complete" {
		t.Fatal("late cancel changed completion")
	}
	wrong := job
	wrong.Token = uuid.New()
	if s.Handle(wrong) == nil {
		t.Fatal("wrong token accepted")
	}
}

func TestAgentDownloadKeepsKnownGeometry(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	data := bytes.Repeat([]byte{0, 255, 10}, 1000)
	source := filepath.Join(dir, "source")
	destPath := filepath.Join(dir, "server-result")
	_ = os.WriteFile(source, data, 0600)
	f := begin(wire.Download, source, destPath, -1)
	job := binding(s, f)
	if err := s.Handle(job); err != nil {
		t.Fatal(err)
	}
	outgoing := phase(t, s)
	announced := outgoing.Payload.(wire.Transfer)
	if announced.TotalSize != int64(len(data)) {
		t.Fatal("unknown source total was not announced")
	}
	dest, err := engine.NewFileDestination(destPath)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := engine.NewReceiver(announced, dest)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		reply, err := receiver.Handle(outgoing.Payload.(wire.Transfer))
		if err != nil {
			t.Fatal(err)
		}
		job.Payload = reply
		if err = s.Handle(job); err != nil {
			t.Fatal(err)
		}
		outgoing = phase(t, s)
		if reply.State == "Complete" {
			if outgoing.Payload.(wire.Transfer).State != "Complete" {
				t.Fatal("terminal receipt lost")
			}
			break
		}
	}
	got, _ := os.ReadFile(destPath)
	if !bytes.Equal(got, data) {
		t.Fatal("download bytes differ")
	}
}

func TestAgentCancelPreservesOriginal(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	path := filepath.Join(dir, "target")
	_ = os.WriteFile(path, []byte("sentinel"), 0600)
	f := begin(wire.Upload, "source", path, 2048)
	job := binding(s, f)
	if err := s.Handle(job); err != nil {
		t.Fatal(err)
	}
	_ = phase(t, s)
	cancel := f
	cancel.Source = ""
	cancel.Destination = ""
	cancel.Phase = wire.TransferCancel
	job.Payload = cancel
	if err := s.Handle(job); err != nil {
		t.Fatal(err)
	}
	response := phase(t, s).Payload.(wire.Transfer)
	if response.State != "Canceled" || response.CleanupError != "" {
		t.Fatal(response.State, response.CleanupError)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "sentinel" {
		t.Fatal("cancel changed original")
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 1 {
		t.Fatal("partial leaked")
	}
}

// The producer is replaced by an owned benign file; Windows collection is not run.
func TestGeneratedFileWaitsForGrantAndCleansOwnedSource(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	source := filepath.Join(dir, "generated.tmp")
	data := bytes.Repeat([]byte{0, 255, 7}, 900)
	if err := os.WriteFile(source, data, 0600); err != nil {
		t.Fatal(err)
	}
	job := binding(s, wire.Transfer{})
	if err := s.Generated(job, source, "fixture.bin"); err != nil {
		t.Fatal(err)
	}
	initial := phase(t, s)
	announcement := initial.Payload.(wire.Transfer)
	if announcement.Phase != wire.TransferBegin || len(announcement.Data) != 0 {
		t.Fatal("producer sent data before grant")
	}
	if s.entries[job.ID].sender != nil {
		t.Fatal("source opened before grant")
	}
	announcement.ChunkSize = 1024
	initial.Payload = announcement
	if err := s.Handle(initial); err != nil {
		t.Fatal(err)
	}
	outgoing := phase(t, s)
	dest, err := engine.NewFileDestination(filepath.Join(dir, "received"))
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := engine.NewReceiver(outgoing.Payload.(wire.Transfer), dest)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		response, err := receiver.Handle(outgoing.Payload.(wire.Transfer))
		if err != nil {
			t.Fatal(err)
		}
		initial.Payload = response
		if err = s.Handle(initial); err != nil {
			t.Fatal(err)
		}
		outgoing = phase(t, s)
		if response.State == "Complete" {
			break
		}
	}
	if outgoing.Payload.(wire.Transfer).State != "Complete" {
		t.Fatal("generated delivery incomplete")
	}
	got, err := os.ReadFile(filepath.Join(dir, "received"))
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("generated bytes differ", err)
	}
	if _, err = os.Stat(source); !os.IsNotExist(err) {
		t.Fatal("generated source leaked", err)
	}
}

func TestGeneratedQueuedCancelRemovesOnlyOwnedFile(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	source := filepath.Join(dir, "generated")
	_ = os.WriteFile(source, []byte("benign generated fixture"), 0600)
	job := binding(s, wire.Transfer{})
	if err := s.Generated(job, source, "fixture.bin"); err != nil {
		t.Fatal(err)
	}
	initial := phase(t, s)
	f := initial.Payload.(wire.Transfer)
	f.Phase = wire.TransferCancel
	f.Source = ""
	f.ChunkSize = 1024
	initial.Payload = f
	if err := s.Handle(initial); err != nil {
		t.Fatal(err)
	}
	result := phase(t, s).Payload.(wire.Transfer)
	if result.State != "Canceled" || result.CleanupError != "" {
		t.Fatal(result.State, result.CleanupError)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatal("queued producer file leaked", err)
	}
}

func TestShutdownCleansActivePartialAndKeepsOriginal(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	path := filepath.Join(dir, "target")
	_ = os.WriteFile(path, []byte("sentinel"), 0600)
	job := binding(s, begin(wire.Upload, "source", path, 2048))
	if err := s.Handle(job); err != nil {
		t.Fatal(err)
	}
	_ = phase(t, s)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	files, _ := os.ReadDir(dir)
	if len(files) != 1 {
		t.Fatal("shutdown left an owned partial")
	}
	got, _ := os.ReadFile(path)
	if string(got) != "sentinel" {
		t.Fatal("shutdown changed original")
	}
	if err := s.Handle(job); err == nil {
		t.Fatal("shutdown accepted new work")
	}
}

func TestConcurrentGeneratedGrantAndCancelKeepsBinding(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	source := filepath.Join(dir, "fixture")
	_ = os.WriteFile(source, bytes.Repeat([]byte{1}, 4096), 0600)
	job := binding(s, wire.Transfer{})
	if err := s.Generated(job, source, "fixture.bin"); err != nil {
		t.Fatal(err)
	}
	grant := phase(t, s)
	f := grant.Payload.(wire.Transfer)
	f.ChunkSize = 1024
	grant.Payload = f
	var workers sync.WaitGroup
	for i := 0; i < 8; i++ {
		workers.Add(1)
		go func() { defer workers.Done(); _ = s.Handle(grant) }()
	}
	workers.Wait()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(source); !os.IsNotExist(err) {
		t.Fatal("owned source survived cancellation", err)
	}
}

// TestExactReplayKeepsReadyReplyEligible models a response arriving after local
// work finished but before the ordinary collector has sent its ready reply.
// A worker barrier makes restarting duplicate work observably block progress.
func TestExactReplayKeepsReadyReplyEligible(t *testing.T) {
	for _, name := range []string{"upload-begin", "upload-data", "download-begin", "download-ack"} {
		t.Run(name, func(t *testing.T) {
			s := testService()
			dir := t.TempDir()
			source, destination := filepath.Join(dir, "source"), filepath.Join(dir, "destination")
			data := bytes.Repeat([]byte{0, 255, 17, 128}, 512)
			if err := os.WriteFile(source, data, 0600); err != nil {
				t.Fatal(err)
			}
			direction, size := wire.Upload, int64(len(data))
			if name == "download-begin" || name == "download-ack" {
				direction, size = wire.Download, -1
			}
			f := begin(direction, source, destination, size)
			job := binding(s, f)
			if err := s.Handle(job); err != nil {
				t.Fatal(err)
			}
			if name == "upload-data" || name == "download-ack" {
				initial := phase(t, s).Payload.(wire.Transfer)
				if name == "upload-data" {
					f.Phase, f.Source, f.Destination, f.Data = wire.TransferData, "", "", data[:1024]
				} else {
					f = initial
					f.Phase, f.Source, f.Destination = wire.TransferAck, "", ""
				}
				job.Payload = f
				if err := s.Handle(job); err != nil {
					t.Fatal(err)
				}
			}
			select {
			case <-s.Wake():
			case <-time.After(3 * time.Second):
				t.Fatal("worker did not prepare a reply")
			}
			blocked := make(chan struct{})
			var release sync.Once
			defer func() {
				release.Do(func() { close(blocked) })
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				if err := s.Shutdown(ctx); err != nil {
					t.Error(err)
				}
			}()
			s.fit = func(wire.Transfer) error { <-blocked; return nil }
			if err := s.Handle(job); err != nil {
				t.Fatal(err)
			}
			ready := s.Outbound()
			if len(ready) != 1 {
				t.Fatal("exact replay hid a ready reply behind another worker")
			}
			reply := ready[0].Payload.(wire.Transfer)
			if name == "upload-begin" && (reply.Phase != wire.TransferAck || reply.Offset != 0) {
				t.Fatal("begin acknowledgement changed")
			}
			if name == "upload-data" && (reply.Phase != wire.TransferAck || reply.Offset != 1024) {
				t.Fatal("data acknowledgement changed")
			}
			if name == "download-begin" && (reply.Phase != wire.TransferBegin || reply.TotalSize != int64(len(data))) {
				t.Fatal("source announcement changed")
			}
			if name == "download-ack" && (reply.Phase != wire.TransferData || reply.Offset != 0 || !bytes.Equal(reply.Data, data[:1024])) {
				t.Fatal("pending source chunk changed")
			}
			release.Do(func() { close(blocked) })
		})
	}
}

// TestContradictoryReplayStillFails ensures ready-response reuse never treats an
// altered duplicate chunk as the previously validated input.
func TestContradictoryReplayStillFails(t *testing.T) {
	s := testService()
	dir := t.TempDir()
	destination := filepath.Join(dir, "destination")
	if err := os.WriteFile(destination, []byte("sentinel"), 0640); err != nil {
		t.Fatal(err)
	}
	f := begin(wire.Upload, "source", destination, 2048)
	job := binding(s, f)
	if err := s.Handle(job); err != nil {
		t.Fatal(err)
	}
	_ = phase(t, s)
	f.Phase, f.Source, f.Destination, f.Data = wire.TransferData, "", "", make([]byte, 1024)
	job.Payload = f
	if err := s.Handle(job); err != nil {
		t.Fatal(err)
	}
	first := phase(t, s).Payload.(wire.Transfer)
	if first.Phase != wire.TransferAck || first.Offset != 1024 {
		t.Fatal("first chunk not confirmed")
	}
	f.Data = append([]byte(nil), f.Data...)
	f.Data[0] = 1
	job.Payload = f
	if err := s.Handle(job); err != nil {
		t.Fatal(err)
	}
	result := phase(t, s).Payload.(wire.Transfer)
	if result.Phase != wire.TransferResult || result.State != "Failed" {
		t.Fatal("contradictory duplicate was acknowledged")
	}
	got, err := os.ReadFile(destination)
	if err != nil || string(got) != "sentinel" {
		t.Fatal("contradictory duplicate changed the destination")
	}
}
