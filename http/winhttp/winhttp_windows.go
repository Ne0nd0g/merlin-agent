//go:build http || winhttp || !(http2 || http3 || mythic || smb || tcp || udp)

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

// Package winhttp provides HTTP clients using the Windows WinHTTP API
package winhttp

import (
	// Standard
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	// 3rd Party
	winhttp2 "github.com/Ne0nd0g/winhttp"

	// Internal
	"github.com/Ne0nd0g/merlin-agent/v2/cli"
)

// NewHTTPClient returns an HTTP/1.1 client using the Windows WinHTTP API
func NewHTTPClient(protocol, proxyURL string, insecure bool) (*winhttp2.Client, error) {
	cli.Message(cli.DEBUG, "http/winhttp/winhttp_windows.go/NewHTTPClient(): Entering into function...")
	cli.Message(cli.DEBUG, fmt.Sprintf("Protocol: %s, explicit proxy: %t, insecure: %t", protocol, proxyURL != "", insecure))
	var proxyFunc func(*http.Request) (*url.URL, error)
	if proxyURL != "" {
		proxy, err := explicitProxy(proxyURL)
		if err != nil {
			return nil, err
		}
		proxyFunc = http.ProxyURL(proxy)
	}
	client, err := winhttp2.NewHTTPClient()
	if err != nil {
		return nil, err
	}
	tlsConfig := tls.Config{
		Time:                        nil,
		Certificates:                nil,
		GetCertificate:              nil,
		GetClientCertificate:        nil,
		GetConfigForClient:          nil,
		VerifyPeerCertificate:       nil,
		VerifyConnection:            nil,
		RootCAs:                     nil,
		NextProtos:                  nil,
		ServerName:                  "",
		ClientAuth:                  0,
		ClientCAs:                   nil,
		InsecureSkipVerify:          insecure,
		CipherSuites:                nil,
		SessionTicketsDisabled:      false,
		ClientSessionCache:          nil,
		UnwrapSession:               nil,
		WrapSession:                 nil,
		MinVersion:                  0,
		MaxVersion:                  0,
		CurvePreferences:            nil,
		DynamicRecordSizingDisabled: false,
		Renegotiation:               0,
		KeyLogWriter:                nil,
	}
	transport := http.Transport{
		Proxy:                  proxyFunc,
		OnProxyConnectResponse: nil,
		DialContext:            nil,
		DialTLSContext:         nil,
		TLSClientConfig:        &tlsConfig,
		TLSHandshakeTimeout:    0,
		DisableKeepAlives:      false,
		DisableCompression:     false,
		MaxIdleConns:           0,
		MaxIdleConnsPerHost:    0,
		MaxConnsPerHost:        0,
		IdleConnTimeout:        0,
		ResponseHeaderTimeout:  0,
		ExpectContinueTimeout:  0,
		TLSNextProto:           nil,
		ProxyConnectHeader:     nil,
		GetProxyConnectHeader:  nil,
		MaxResponseHeaderBytes: 0,
		WriteBufferSize:        0,
		ReadBufferSize:         0,
		ForceAttemptHTTP2:      false,
	}
	client.Transport = &transport
	return client, nil
}

// explicitProxy accepts the URL form produced by the Mythic payload builder
// and the host:port form accepted by the standalone agent. Validate locally:
// the shared proxy parser logs raw user-info and selects environment proxies
// for an empty setting, which would change WinHTTP's automatic selection.
func explicitProxy(value string) (*url.URL, error) {
	const invalid = "WinHTTP proxy must be one unauthenticated HTTP endpoint"
	if !strings.Contains(value, "://") {
		value = "http://" + value
	}
	proxy, err := url.Parse(value)
	if err != nil || proxy == nil || strings.ToLower(proxy.Scheme) != "http" ||
		proxy.Hostname() == "" || proxy.User != nil || strings.HasSuffix(proxy.Host, ":") ||
		strings.ContainsAny(proxy.Host, ";,= \t\r\n") ||
		(strings.Count(proxy.Host, ":") > 1 && !strings.HasPrefix(proxy.Host, "[")) ||
		proxy.Path != "" || proxy.RawQuery != "" || proxy.ForceQuery || proxy.Fragment != "" || proxy.Opaque != "" {
		return nil, errors.New(invalid)
	}
	if proxy.Port() != "" {
		port, err := strconv.Atoi(proxy.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, errors.New(invalid)
		}
	}
	proxy.Scheme = "http"
	return proxy, nil
}
