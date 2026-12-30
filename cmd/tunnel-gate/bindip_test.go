package main

import (
	"io"
	"log/slog"
	"net"
	"testing"

	"tunnel-gate/internal/transport"
)

func TestBindIPConflictRulesAndParsing(t *testing.T) {
	specs, err := parsePortSpecs([]string{"53", "0.0.0.0:53", "[2603:db8::1]:53", "[2603:db8::2]:53-54"})
	if err != nil {
		t.Fatalf("parsePortSpecs: %v", err)
	}
	if len(specs) != 4 || specs[0].BindIP != "" || specs[1].BindIP != "0.0.0.0" || specs[2].BindIP != "2603:db8::1" || specs[3].End != 54 {
		t.Fatalf("unexpected parsed specs: %+v", specs)
	}
	if !bindIPsConflict("", "2603:db8::1") {
		t.Fatal("wildcard must conflict with specific bindIP")
	}
	if bindIPsConflict("0.0.0.0", "2603:db8::1") {
		t.Fatal("IPv4 0.0.0.0 must not conflict with specific IPv6")
	}
	if bindIPsConflict("2603:db8::1", "2603:db8::2") {
		t.Fatal("distinct IPv6 addresses must not conflict on same port")
	}
	if !bindIPsConflict("2603:db8::1", "2603:db8::1") {
		t.Fatal("identical IPv6 addresses must conflict on same port")
	}

	s := newServer("127.0.0.1:0", "127.0.0.1:0", "", "adm", "panel.example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.apps["a1"] = App{ID: "a1", Name: "dns1", TCPPorts: []PortRange{{Start: 53, End: 53, BindIP: "2603:db8::1"}}}
	if err := s.checkConflictsLocked("", nil, []PortRange{{Start: 53, End: 53, BindIP: "2603:db8::2"}}, nil); err != nil {
		t.Fatalf("distinct IPv6 should not conflict: %v", err)
	}
	if err := s.checkConflictsLocked("", nil, []PortRange{{Start: 53, End: 53}}, nil); err == nil {
		t.Fatal("wildcard should conflict with existing specific IPv6 bind")
	}

	// Same app authorized with wildcard :53 may bind BOTH 127.0.0.1 and ::1 on the same ephemeral port.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	authApp := App{ID: "phleet", Name: "phleet", TCPPorts: []PortRange{{Start: port, End: port}}}
	_, tcpBinds, _, _, err := s.validateHello(authApp, transport.ClientHello{
		TCP: []transport.PortRoute{
			{PublicPort: port, BindIP: "127.0.0.1", Target: "127.0.0.1:15402"},
			{PublicPort: port, BindIP: "::1", Target: "127.0.0.1:15403"},
		},
	})
	if err != nil {
		t.Fatalf("validateHello dual bindIP failed: %v", err)
	}
	if len(tcpBinds) != 2 {
		t.Fatalf("expected 2 distinct tcp binds, got %+v", tcpBinds)
	}
	// Wildcard + specific on same port in one hello must be rejected.
	if _, _, _, _, err := s.validateHello(authApp, transport.ClientHello{
		TCP: []transport.PortRoute{
			{PublicPort: port, Target: "127.0.0.1:15402"},
			{PublicPort: port, BindIP: "::1", Target: "127.0.0.1:15403"},
		},
	}); err == nil {
		t.Fatal("expected conflict between wildcard and ::1 in same hello")
	}
}
