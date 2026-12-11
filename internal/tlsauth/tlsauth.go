package tlsauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var ErrUntrustedPeer = errors.New("peer certificate fingerprint is not trusted")

type Manager struct {
	mu          sync.RWMutex
	dir         string
	certPath    string
	keyPath     string
	trustPath   string
	cert        tls.Certificate
	fingerprint string
	trusted     map[string]string
	lastUntrust string
	autoPair    bool
	onUntrusted func(fp string)
	onAutoPair  func(fp string)
}

func NewManager(configDir string) (*Manager, error) {
	tlsDir := filepath.Join(configDir, "tls")
	if err := os.MkdirAll(tlsDir, 0700); err != nil {
		return nil, err
	}
	m := &Manager{
		dir:       tlsDir,
		certPath:  filepath.Join(tlsDir, "deskflow-go.crt"),
		keyPath:   filepath.Join(tlsDir, "deskflow-go.key"),
		trustPath: filepath.Join(tlsDir, "trusted_fingerprints.json"),
		trusted:   make(map[string]string),
		autoPair:  true,
	}
	if err := m.loadOrGenerate(); err != nil {
		return nil, err
	}
	_ = m.loadTrusted()
	return m, nil
}

func (m *Manager) SetAutoPair(enabled bool) {
	m.mu.Lock()
	m.autoPair = enabled
	m.mu.Unlock()
}

func (m *Manager) SetUntrustedCallback(fn func(fp string)) {
	m.mu.Lock()
	m.onUntrusted = fn
	m.mu.Unlock()
}

func (m *Manager) SetAutoPairCallback(fn func(fp string)) {
	m.mu.Lock()
	m.onAutoPair = fn
	m.mu.Unlock()
}

func (m *Manager) Fingerprint() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.fingerprint
}

func (m *Manager) ClearUntrusted() {
	m.mu.Lock()
	m.lastUntrust = ""
	m.mu.Unlock()
}

func (m *Manager) LastUntrusted() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastUntrust
}

func (m *Manager) TrustedList() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.trusted))
	for k, v := range m.trusted {
		out[k] = v
	}
	return out
}

func (m *Manager) TrustFingerprint(fp, label string) error {
	fp = NormalizeFingerprint(fp)
	if fp == "" {
		return errors.New("empty fingerprint")
	}
	m.mu.Lock()
	if label == "" {
		label = time.Now().Format("2006-01-02 15:04:05")
	}
	m.trusted[fp] = label
	if m.lastUntrust == fp {
		m.lastUntrust = ""
	}
	err := m.saveTrustedLocked()
	m.mu.Unlock()
	return err
}

func (m *Manager) RevokeFingerprint(fp string) error {
	fp = NormalizeFingerprint(fp)
	m.mu.Lock()
	delete(m.trusted, fp)
	err := m.saveTrustedLocked()
	m.mu.Unlock()
	return err
}

func (m *Manager) IsTrusted(fp string) bool {
	fp = NormalizeFingerprint(fp)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if fp == m.fingerprint {
		return true
	}
	_, ok := m.trusted[fp]
	return ok
}

func (m *Manager) Regenerate() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.generateLocked()
}

func (m *Manager) loadOrGenerate() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, err := os.Stat(m.certPath); err == nil {
		if _, err := os.Stat(m.keyPath); err == nil {
			if err := m.loadCertLocked(); err == nil {
				return nil
			}
		}
	}
	return m.generateLocked()
}

func (m *Manager) loadCertLocked() error {
	cert, err := tls.LoadX509KeyPair(m.certPath, m.keyPath)
	if err != nil {
		return err
	}
	if len(cert.Certificate) == 0 {
		return errors.New("empty certificate chain")
	}
	m.cert = cert
	m.fingerprint = FingerprintDER(cert.Certificate[0])
	return nil
}

func (m *Manager) generateLocked() error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "DeskflowGo",
			Organization: []string{"DeskflowGo Personal"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}

	if err := writeFileStrict(m.keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}), 0600); err != nil {
		return err
	}
	if err := writeFileStrict(m.certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}), 0644); err != nil {
		return err
	}
	return m.loadCertLocked()
}

func writeFileStrict(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer f.Close()
	_ = f.Chmod(perm)
	_, err = f.Write(data)
	return err
}

func (m *Manager) loadTrusted() error {
	data, err := os.ReadFile(m.trustPath)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return json.Unmarshal(data, &m.trusted)
}

func (m *Manager) saveTrustedLocked() error {
	data, err := json.MarshalIndent(m.trusted, "", "  ")
	if err != nil {
		return err
	}
	return writeFileStrict(m.trustPath, data, 0600)
}

func (m *Manager) ServerTLSConfig(requireClientCert bool) *tls.Config {
	m.mu.RLock()
	cert := m.cert
	m.mu.RUnlock()

	auth := tls.NoClientCert
	if requireClientCert {
		auth = tls.RequireAnyClientCert
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   auth,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if !requireClientCert {
				return nil
			}
			return m.verifyPeer(rawCerts)
		},
	}
}

// ServerTLSConfigAllowPair accepts any valid self-signed client certificate during the TLS 1.3
// handshake so handleServerConn can enforce strict trust for Control/Data channels while allowing
// untrusted devices onto ChannelPair ('P') for 6-digit SPAKE2 pairing.
func (m *Manager) ServerTLSConfigAllowPair() *tls.Config {
	m.mu.RLock()
	cert := m.cert
	m.mu.RUnlock()
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return ErrUntrustedPeer
			}
			return nil
		},
	}
}

// ClientTLSConfigForPair allows connecting to an unpaired server over TLS 1.3 solely on ChannelPair;
// authenticity is established via SPAKE2 bound to the server leaf certificate fingerprint.
func (m *Manager) ClientTLSConfigForPair() *tls.Config {
	m.mu.RLock()
	cert := m.cert
	m.mu.RUnlock()
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return ErrUntrustedPeer
			}
			return nil
		},
	}
}

// PeerCertFingerprint extracts the SHA-256 fingerprint of the peer leaf certificate from a TLS conn.
func PeerCertFingerprint(conn net.Conn) string {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return ""
	}
	st := tc.ConnectionState()
	if len(st.PeerCertificates) == 0 {
		return ""
	}
	return FingerprintDER(st.PeerCertificates[0].Raw)
}

func (m *Manager) ClientTLSConfig() *tls.Config {
	m.mu.RLock()
	cert := m.cert
	m.mu.RUnlock()

	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		Certificates:       []tls.Certificate{cert},
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return m.verifyPeer(rawCerts)
		},
	}
}

func (m *Manager) verifyPeer(rawCerts [][]byte) error {
	if len(rawCerts) == 0 {
		return ErrUntrustedPeer
	}
	fp := FingerprintDER(rawCerts[0])
	if m.IsTrusted(fp) {
		return nil
	}
	m.mu.Lock()
	auto := m.autoPair
	cbAuto := m.onAutoPair
	cbUntrust := m.onUntrusted
	if auto {
		m.trusted[fp] = "局域网自动配对 " + time.Now().Format("01-02 15:04")
		m.lastUntrust = ""
		_ = m.saveTrustedLocked()
		m.mu.Unlock()
		if cbAuto != nil {
			cbAuto(fp)
		}
		return nil
	}
	m.lastUntrust = fp
	m.mu.Unlock()
	if cbUntrust != nil {
		cbUntrust(fp)
	}
	return fmt.Errorf("%w: %s", ErrUntrustedPeer, fp)
}

func FingerprintDER(der []byte) string {
	sum := sha256.Sum256(der)
	raw := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(raw); i += 2 {
		parts = append(parts, raw[i:i+2])
	}
	return strings.Join(parts, ":")
}

func NormalizeFingerprint(fp string) string {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(fp), ":", ""))
	clean = strings.ReplaceAll(clean, " ", "")
	if len(clean) != 64 {
		return ""
	}
	var parts []string
	for i := 0; i < len(clean); i += 2 {
		parts = append(parts, clean[i:i+2])
	}
	return strings.Join(parts, ":")
}
