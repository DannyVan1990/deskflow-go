package tlsauth

import (
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"math/big"
)

// Pure Go standard-library SPAKE2 over NIST P-256 (RFC 9382) bound to TLS 1.3 peer certificate fingerprints.
// Provides zero-knowledge 6-digit pairing verification immune to active MITM and offline brute-force attacks.
var (
	// RFC 9382 Section 4 P-256 M and N generators (uncompressed 0x04 || X || Y)
	spake2Mx, spake2My = mustParseP256("04886e2f97ace46e55ba9dd7242579f2993b64e16ef3dcab95afd497333d8fa12f5ff355163e43ce224e0b0e65ff02ac8e5c7be09419c785e0ca547d55a12e2d20")
	spake2Nx, spake2Ny = mustParseP256("04d8bbd6c639c62937b04d997f38c3770719c629d7014d49a24b4f98baa1292b4907d60aa6bfade45008a636337f5168c64d9bd36034808cd564490b1e656edbe7")
)

func mustParseP256(hexPoint string) (*big.Int, *big.Int) {
	b, err := hex.DecodeString(hexPoint)
	if err != nil {
		panic(err)
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), b)
	if x == nil || !elliptic.P256().IsOnCurve(x, y) {
		panic("invalid RFC 9382 P-256 generator")
	}
	return x, y
}

func spake2ScalarW(code, pairID string) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("DFG1-SPAKE2-W-V1:"))
	_, _ = h.Write([]byte(pairID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(code))
	sum := h.Sum(nil)
	n := elliptic.P256().Params().N
	w := new(big.Int).SetBytes(sum)
	w.Mod(w, new(big.Int).Sub(n, big.NewInt(1)))
	w.Add(w, big.NewInt(1))
	out := make([]byte, 32)
	w.FillBytes(out)
	return out
}

func randomP256Scalar() ([]byte, error) {
	n := elliptic.P256().Params().N
	k, err := rand.Int(rand.Reader, new(big.Int).Sub(n, big.NewInt(1)))
	if err != nil {
		return nil, err
	}
	k.Add(k, big.NewInt(1))
	out := make([]byte, 32)
	k.FillBytes(out)
	return out, nil
}

func negateP256(x, y *big.Int) (*big.Int, *big.Int) {
	p := elliptic.P256().Params().P
	ny := new(big.Int).Sub(p, y)
	ny.Mod(ny, p)
	return new(big.Int).Set(x), ny
}

func derivePairConfirmKeys(kx, ky *big.Int, pairID, clientFP, serverFP string, clientNonce, serverNonce, pubX, pubY []byte) (clientConfirm, serverConfirm []byte) {
	th := sha256.New()
	_, _ = th.Write([]byte("DFG1-PAIR-TRANSCRIPT-V1"))
	_, _ = th.Write([]byte(pairID))
	_, _ = th.Write([]byte(NormalizeFingerprint(clientFP)))
	_, _ = th.Write([]byte(NormalizeFingerprint(serverFP)))
	_, _ = th.Write(clientNonce)
	_, _ = th.Write(serverNonce)
	_, _ = th.Write(pubX)
	_, _ = th.Write(pubY)
	transcript := th.Sum(nil)

	kh := sha256.New()
	_, _ = kh.Write(elliptic.Marshal(elliptic.P256(), kx, ky))
	_, _ = kh.Write(transcript)
	confirmKey := kh.Sum(nil)

	mc := hmac.New(sha256.New, confirmKey)
	_, _ = mc.Write([]byte("client"))
	_, _ = mc.Write(transcript)
	clientConfirm = mc.Sum(nil)

	ms := hmac.New(sha256.New, confirmKey)
	_, _ = ms.Write([]byte("server"))
	_, _ = ms.Write(transcript)
	serverConfirm = ms.Sum(nil)
	return clientConfirm, serverConfirm
}

type SPAKE2Server struct {
	yScalar []byte
	pubY    []byte
	wScalar []byte
	pairID  string
}

func NewSPAKE2Server(code, pairID string) (*SPAKE2Server, error) {
	curve := elliptic.P256()
	y, err := randomP256Scalar()
	if err != nil {
		return nil, err
	}
	w := spake2ScalarW(code, pairID)
	ygx, ygy := curve.ScalarBaseMult(y)
	wnx, wny := curve.ScalarMult(spake2Nx, spake2Ny, w)
	pubYx, pubYy := curve.Add(ygx, ygy, wnx, wny)
	return &SPAKE2Server{
		yScalar: y,
		pubY:    elliptic.Marshal(curve, pubYx, pubYy),
		wScalar: w,
		pairID:  pairID,
	}, nil
}

func (s *SPAKE2Server) PublicY() []byte {
	cp := make([]byte, len(s.pubY))
	copy(cp, s.pubY)
	return cp
}

// VerifyClient checks the client's SPAKE2 X and ClientConfirm in constant time.
// On success, returns ServerConfirm to prove server identity back to the client.
func (s *SPAKE2Server) VerifyClient(pubX, clientConfirm []byte, clientFP, serverFP string, clientNonce, serverNonce []byte) ([]byte, bool) {
	curve := elliptic.P256()
	xx, xy := elliptic.Unmarshal(curve, pubX)
	if xx == nil || !curve.IsOnCurve(xx, xy) {
		return nil, false
	}
	wmx, wmy := curve.ScalarMult(spake2Mx, spake2My, s.wScalar)
	negWMx, negWMy := negateP256(wmx, wmy)
	unblindX, unblindY := curve.Add(xx, xy, negWMx, negWMy)
	if unblindX.Sign() == 0 && unblindY.Sign() == 0 {
		return nil, false
	}
	kx, ky := curve.ScalarMult(unblindX, unblindY, s.yScalar)
	if kx.Sign() == 0 && ky.Sign() == 0 {
		return nil, false
	}
	expectedClient, serverConfirm := derivePairConfirmKeys(kx, ky, s.pairID, clientFP, serverFP, clientNonce, serverNonce, pubX, s.pubY)
	if subtle.ConstantTimeCompare(clientConfirm, expectedClient) != 1 {
		return nil, false
	}
	return serverConfirm, true
}

type SPAKE2Client struct {
	pubX            []byte
	clientConfirm   []byte
	expectedServerC []byte
}

func ComputeSPAKE2Client(code, pairID string, pubY []byte, clientFP, serverFP string, clientNonce, serverNonce []byte) (*SPAKE2Client, error) {
	curve := elliptic.P256()
	yx, yy := elliptic.Unmarshal(curve, pubY)
	if yx == nil || !curve.IsOnCurve(yx, yy) {
		return nil, errors.New("invalid server pairing key")
	}
	x, err := randomP256Scalar()
	if err != nil {
		return nil, err
	}
	w := spake2ScalarW(code, pairID)
	xgx, xgy := curve.ScalarBaseMult(x)
	wmx, wmy := curve.ScalarMult(spake2Mx, spake2My, w)
	pubXx, pubXy := curve.Add(xgx, xgy, wmx, wmy)
	pubX := elliptic.Marshal(curve, pubXx, pubXy)

	wnx, wny := curve.ScalarMult(spake2Nx, spake2Ny, w)
	negWNx, negWNy := negateP256(wnx, wny)
	unblindX, unblindY := curve.Add(yx, yy, negWNx, negWNy)
	if unblindX.Sign() == 0 && unblindY.Sign() == 0 {
		return nil, errors.New("degenerate pairing point")
	}
	kx, ky := curve.ScalarMult(unblindX, unblindY, x)
	if kx.Sign() == 0 && ky.Sign() == 0 {
		return nil, errors.New("degenerate shared secret")
	}
	clientConfirm, serverConfirm := derivePairConfirmKeys(kx, ky, pairID, clientFP, serverFP, clientNonce, serverNonce, pubX, pubY)
	return &SPAKE2Client{
		pubX:            pubX,
		clientConfirm:   clientConfirm,
		expectedServerC: serverConfirm,
	}, nil
}

func (c *SPAKE2Client) PublicX() []byte        { return c.pubX }
func (c *SPAKE2Client) ClientConfirm() []byte  { return c.clientConfirm }
func (c *SPAKE2Client) VerifyServer(sc []byte) bool {
	return len(sc) > 0 && subtle.ConstantTimeCompare(sc, c.expectedServerC) == 1
}

// GenerateSixDigitCode returns a cryptographically random 6-digit pairing code ("000000"-"999999").
func GenerateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000000))
	if err != nil {
		return "", err
	}
	s := n.String()
	for len(s) < 6 {
		s = "0" + s
	}
	return s, nil
}
