package core

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"deskflow-go/internal/config"
	"deskflow-go/internal/filexfer"
	"deskflow-go/internal/protocol"
	"deskflow-go/internal/tlsauth"
)

func TestProtocolFrameCapProtection(t *testing.T) {
	// Malicious header declaring 100 MiB payload must be rejected before allocation (DF-03)
	var bad [9]byte
	copy(bad[0:4], protocol.MagicBytes[:])
	bad[4] = byte(protocol.MsgHello)
	bad[5], bad[6], bad[7], bad[8] = 0x06, 0x40, 0x00, 0x00 // 100 MiB
	_, err := protocol.ReadFrame(bytes.NewReader(bad[:]), protocol.MaxControlFrameSize)
	if err == nil {
		t.Fatal("expected oversized frame to be rejected")
	}
}

func TestDualChannelTLSAndFileTransfer(t *testing.T) {
	tmp := t.TempDir()
	srvTLS, err := tlsauth.NewManager(filepath.Join(tmp, "srv"))
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := tlsauth.NewManager(filepath.Join(tmp, "cli"))
	if err != nil {
		t.Fatal(err)
	}

	// Mutually trust SHA-256 fingerprints
	if err := srvTLS.TrustFingerprint(cliTLS.Fingerprint(), "client"); err != nil {
		t.Fatal(err)
	}
	if err := cliTLS.TrustFingerprint(srvTLS.Fingerprint(), "server"); err != nil {
		t.Fatal(err)
	}

	srvCfg := config.Default()
	srvCfg.Mode = "server"
	srvCfg.BindAddress = "127.0.0.1"
	srvCfg.Port = 34891
	srvCfg.FileInboxDir = filepath.Join(tmp, "srv_inbox")

	cliCfg := config.Default()
	cliCfg.Mode = "client"
	cliCfg.ServerHost = "127.0.0.1"
	cliCfg.Port = 34891
	cliCfg.FileInboxDir = filepath.Join(tmp, "cli_inbox")

	srv := NewEngine(srvCfg, srvTLS, NewLogger(100))
	cli := NewEngine(cliCfg, cliTLS, NewLogger(100))

	if err := srv.Start(); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer srv.Stop()

	if err := cli.Start(); err != nil {
		t.Fatalf("client start failed: %v", err)
	}
	defer cli.Stop()

	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Status().Connected && cli.Status().Connected {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !srv.Status().Connected || !cli.Status().Connected {
		t.Fatal("server and client failed to establish TLS 1.3 dual-channel connection")
	}

	// Send a test file from server to client over independent data channel
	payload := bytes.Repeat([]byte("DeskflowGo-Test-Payload-"), 2000)
	if err := srv.SendFileBytes("hello.txt", payload); err != nil {
		t.Fatalf("SendFileBytes failed: %v", err)
	}

	var saved string
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		for _, tr := range cli.FileManager().History() {
			if tr.FileName == "hello.txt" && tr.State == "done" {
				saved = tr.SavedPath
				break
			}
		}
		if saved != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if saved == "" {
		t.Fatal("client did not finish receiving file")
	}
	got, err := os.ReadFile(saved)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("received file contents do not match sent payload")
	}
}

func TestSPAKE2PairingSuccessAndWrongCode(t *testing.T) {
	tmp := t.TempDir()
	srvTLS, err := tlsauth.NewManager(filepath.Join(tmp, "srv"))
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := tlsauth.NewManager(filepath.Join(tmp, "cli"))
	if err != nil {
		t.Fatal(err)
	}

	srvCfg := config.Default()
	srvCfg.Mode = "server"
	srvCfg.BindAddress = "127.0.0.1"
	srvCfg.Port = 34899
	srvCfg.FileInboxDir = filepath.Join(tmp, "srv_inbox")

	cliCfg := config.Default()
	cliCfg.Mode = "client"
	cliCfg.ServerHost = ""
	cliCfg.Port = 34899
	cliCfg.FileInboxDir = filepath.Join(tmp, "cli_inbox")

	srv := NewEngine(srvCfg, srvTLS, NewLogger(100))
	cli := NewEngine(cliCfg, cliTLS, NewLogger(100))

	if err := srv.Start(); err != nil {
		t.Fatalf("server start failed: %v", err)
	}
	defer srv.Stop()
	defer cli.Stop()

	// Initiate pairing from client
	if err := cli.StartPairing("127.0.0.1", 34899, "TestServer"); err != nil {
		t.Fatalf("StartPairing failed: %v", err)
	}

	// Wait for server pairing modal status with 6-digit code
	var srvPair *PairingStatus
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if p := srv.Status().Pairing; p != nil && p.Active && len(p.Code) == 6 {
			srvPair = p
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if srvPair == nil {
		t.Fatal("server did not enter pairing modal state with 6-digit code")
	}

	// 1. Wrong code must fail and NOT establish trust
	wrongCode := "000000"
	if srvPair.Code == wrongCode {
		wrongCode = "999999"
	}
	if err := cli.SubmitPairCode(srvPair.PairID, wrongCode); err == nil {
		t.Fatal("expected wrong 6-digit code to be rejected")
	}
	if srvTLS.IsTrusted(cliTLS.Fingerprint()) {
		t.Fatal("server must not trust client after wrong code")
	}

	// 2. Correct code must succeed, mutually trust certificates, and auto-connect
	if err := cli.SubmitPairCode(srvPair.PairID, srvPair.Code); err != nil {
		t.Fatalf("SubmitPairCode with valid code failed: %v", err)
	}
	if !srvTLS.IsTrusted(cliTLS.Fingerprint()) || !cliTLS.IsTrusted(srvTLS.Fingerprint()) {
		t.Fatal("expected mutual TLS fingerprint trust after SPAKE2 pairing")
	}

	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		if srv.Status().Connected && cli.Status().Connected {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !srv.Status().Connected || !cli.Status().Connected {
		t.Fatal("expected automatic control+data connection immediately after pairing")
	}
}

func TestPacerProtectsInteractiveInput(t *testing.T) {
	p := filexfer.NewPacer()
	// Idle: Wait should return immediately
	start := time.Now()
	if err := p.Wait(context.Background(), 16*1024); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > 20*time.Millisecond {
		t.Fatalf("expected idle pacer to be immediate, took %v", time.Since(start))
	}

	// Active input + simulated queueing delay should reduce rate below PacerStartRate
	p.NoteInput()
	if err := p.Wait(context.Background(), 16*1024); err != nil {
		t.Fatal(err)
	}
	time.Sleep(60 * time.Millisecond)
	p.ObserveRTT(2 * time.Millisecond)
	time.Sleep(60 * time.Millisecond)
	p.ObserveRTT(35 * time.Millisecond)
	if p.CurrentRate() >= filexfer.PacerStartRate {
		t.Fatalf("expected pacer to throttle down on high queue delay, got %.0f", p.CurrentRate())
	}
}

func TestAsymmetricTrustAutoTriggersPairing(t *testing.T) {
	tmp := t.TempDir()
	srvTLS, err := tlsauth.NewManager(filepath.Join(tmp, "srv"))
	if err != nil {
		t.Fatal(err)
	}
	cliTLS, err := tlsauth.NewManager(filepath.Join(tmp, "cli"))
	if err != nil {
		t.Fatal(err)
	}
	// Only client trusts server (server revoked client!)
	if err := cliTLS.TrustFingerprint(srvTLS.Fingerprint(), "srv"); err != nil {
		t.Fatal(err)
	}

	srvCfg := config.Default()
	srvCfg.Mode = "server"
	srvCfg.BindAddress = "127.0.0.1"
	srvCfg.Port = 34901
	srvCfg.FileInboxDir = filepath.Join(tmp, "srv_inbox")

	cliCfg := config.Default()
	cliCfg.Mode = "client"
	cliCfg.ServerHost = "127.0.0.1"
	cliCfg.Port = 34901
	cliCfg.FileInboxDir = filepath.Join(tmp, "cli_inbox")

	srv := NewEngine(srvCfg, srvTLS, NewLogger(100))
	cli := NewEngine(cliCfg, cliTLS, NewLogger(100))
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Stop()
	if err := cli.Start(); err != nil {
		t.Fatal(err)
	}
	defer cli.Stop()

	// Both sides must automatically enter the 6-digit pairing modal without deadlocking!
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		sp := srv.Status().Pairing
		cp := cli.Status().Pairing
		if sp != nil && sp.Active && len(sp.Code) == 6 && cp != nil && cp.Active {
			return
		}
		time.Sleep(40 * time.Millisecond)
	}
	t.Fatal("expected asymmetric trust to automatically trigger 6-digit pairing modal on both sides")
}
