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
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Ne0nd0g/merlin-message/jobs"
)

// generatedFixture substitutes only a test-owned file for the Windows-only
// producer, leaving the real module result and transfer ownership path intact.
func generatedFixture(cmd jobs.Command) (string, string, bool, error) {
	if len(cmd.Args) != 3 || cmd.Args[0] != "fixture" {
		return "", "", false, nil
	}
	root := os.Getenv("MERLIN_TRANSFER_FIXTURE_DIR")
	if root == "" || cmd.Args[1] != "0" {
		return "", "", true, fmt.Errorf("owned generated fixture is unavailable")
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return "", "", true, err
	}
	path, err := filepath.Abs(cmd.Args[2])
	if err != nil {
		return "", "", true, err
	}
	relative, err := filepath.Rel(root, path)
	if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(os.PathSeparator)) {
		return "", "", true, fmt.Errorf("generated fixture must be inside the owned directory")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", true, fmt.Errorf("generated fixture is not a regular owned file")
	}
	return path, "generated-fixture.bin", true, nil
}
