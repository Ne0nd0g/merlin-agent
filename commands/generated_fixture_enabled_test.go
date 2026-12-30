//go:build merlin_transfer_acceptance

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

package commands

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Ne0nd0g/merlin-message/jobs"
)

func TestGeneratedFixtureUsesOnlyOwnedRegularFile(t *testing.T) {
	root := t.TempDir()
	t.Setenv("MERLIN_TRANSFER_FIXTURE_DIR", root)
	inside := filepath.Join(root, "fixture.bin")
	if err := os.WriteFile(inside, []byte{0, 255}, 0600); err != nil {
		t.Fatal(err)
	}
	path, name, err := MiniDumpFile(jobs.Command{Args: []string{"fixture", "0", inside}})
	if err != nil || path != inside || name != "generated-fixture.bin" {
		t.Fatalf("fixture: %q %q %v", path, name, err)
	}
	outside := filepath.Join(t.TempDir(), "fixture.bin")
	if err = os.WriteFile(outside, []byte{1}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err = MiniDumpFile(jobs.Command{Args: []string{"fixture", "0", outside}}); err == nil {
		t.Fatal("fixture escaped owned directory")
	}
	if _, _, err = MiniDumpFile(jobs.Command{Args: []string{"fixture", "0", root}}); err == nil {
		t.Fatal("directory accepted as fixture")
	}
}
