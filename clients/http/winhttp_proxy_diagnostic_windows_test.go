//go:build windows && winhttp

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

package http

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Ne0nd0g/merlin-agent/v2/core"
	"github.com/fatih/color"
)

func TestWinHTTPProxyDiagnosticDoesNotPrintUserInfo(t *testing.T) {
	const marker = "user-info-marker"
	var output bytes.Buffer
	previousOutput, previousDebug, previousVerbose := color.Output, core.Debug, core.Verbose
	color.Output, core.Debug, core.Verbose = &output, true, false
	defer func() { color.Output, core.Debug, core.Verbose = previousOutput, previousDebug, previousVerbose }()
	_, err := New(Config{
		Protocol: "http", ClientType: "winhttp", URL: []string{"http://127.0.0.1/"},
		AuthPackage: "none", PSK: "test", Padding: "0", Transformers: "gob-base",
		Proxy: "http://user:" + marker + "@127.0.0.1:8080",
	})
	if err == nil {
		t.Fatal("WinHTTP accepted proxy user-info")
	}
	if strings.Contains(output.String(), marker) || strings.Contains(err.Error(), marker) {
		t.Fatal("proxy user-info appeared in the caller diagnostic")
	}
}
