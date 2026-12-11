package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

var (
	MagicBytes = [4]byte{'D', 'F', 'G', '1'}

	ErrInvalidMagic  = errors.New("invalid protocol magic")
	ErrFrameTooLarge = errors.New("frame exceeds maximum allowed size")
)

const (
	MaxControlFrameSize = 64 * 1024        // 64 KiB cap for control frames
	MaxDataFrameSize    = 16 * 1024 * 1024 // 16 MiB cap for data/screenshot frames
)

const (
	ChannelControl byte = 'C'
	ChannelData    byte = 'D'
	ChannelPair    byte = 'P' // isolated channel for first-time 6-digit SPAKE2 pairing
)

type MsgType uint8

const (
	MsgHello      MsgType = 0x01
	MsgHelloAck   MsgType = 0x02
	MsgPing       MsgType = 0x03
	MsgPong       MsgType = 0x04
	MsgScreenInfo MsgType = 0x05

	MsgEnter       MsgType = 0x10
	MsgLeave       MsgType = 0x11
	MsgMouseMove   MsgType = 0x12
	MsgMouseButton MsgType = 0x13
	MsgMouseWheel  MsgType = 0x14
	MsgKeyEvent    MsgType = 0x15

	MsgClipSync MsgType = 0x20

	MsgFileOffer    MsgType = 0x30
	MsgFileAccept   MsgType = 0x31
	MsgFileChunk    MsgType = 0x32 // legacy JSON base64 chunk
	MsgFileDone     MsgType = 0x33
	MsgFileCancel   MsgType = 0x34
	MsgFileChunkBin MsgType = 0x35 // raw binary chunk (zero base64 overhead)

	MsgPairInit      MsgType = 0x40
	MsgPairChallenge MsgType = 0x41
	MsgPairProof     MsgType = 0x42
	MsgPairResult    MsgType = 0x43
	MsgPairCancel    MsgType = 0x44
)

type Frame struct {
	Type    MsgType
	Payload []byte
}

func WriteFrame(w io.Writer, msgType MsgType, payload []byte, maxSize uint32) error {
	if uint32(len(payload)) > maxSize {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), maxSize)
	}
	buf := make([]byte, 9+len(payload))
	copy(buf[0:4], MagicBytes[:])
	buf[4] = byte(msgType)
	binary.BigEndian.PutUint32(buf[5:9], uint32(len(payload)))
	if len(payload) > 0 {
		copy(buf[9:], payload)
	}
	_, err := w.Write(buf)
	return err
}

func WriteJSON(w io.Writer, msgType MsgType, v any, maxSize uint32) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteFrame(w, msgType, b, maxSize)
}

func ReadFrame(r io.Reader, maxSize uint32) (Frame, error) {
	var hdr [9]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Frame{}, err
	}
	if hdr[0] != MagicBytes[0] || hdr[1] != MagicBytes[1] || hdr[2] != MagicBytes[2] || hdr[3] != MagicBytes[3] {
		return Frame{}, ErrInvalidMagic
	}
	msgType := MsgType(hdr[4])
	length := binary.BigEndian.Uint32(hdr[5:9])
	if length > maxSize {
		return Frame{}, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, length, maxSize)
	}
	if length == 0 {
		return Frame{Type: msgType}, nil
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(io.LimitReader(r, int64(length)), buf); err != nil {
		return Frame{}, err
	}
	return Frame{Type: msgType, Payload: buf}, nil
}

// EncodeFileChunkBin packs a binary file chunk: [1B idLen][idBytes][4B seq][rawData]
func EncodeFileChunkBin(transferID string, seq uint32, data []byte) []byte {
	idb := []byte(transferID)
	if len(idb) > 255 {
		idb = idb[:255]
	}
	out := make([]byte, 1+len(idb)+4+len(data))
	out[0] = byte(len(idb))
	copy(out[1:1+len(idb)], idb)
	binary.BigEndian.PutUint32(out[1+len(idb):1+len(idb)+4], seq)
	copy(out[1+len(idb)+4:], data)
	return out
}

func DecodeFileChunkBin(payload []byte) (transferID string, seq uint32, data []byte, err error) {
	if len(payload) < 6 {
		return "", 0, nil, errors.New("binary chunk too short")
	}
	idLen := int(payload[0])
	if len(payload) < 1+idLen+4 {
		return "", 0, nil, errors.New("binary chunk malformed")
	}
	transferID = string(payload[1 : 1+idLen])
	seq = binary.BigEndian.Uint32(payload[1+idLen : 1+idLen+4])
	data = payload[1+idLen+4:]
	return transferID, seq, data, nil
}

type PingPayload struct {
	SentUnixNano int64 `json:"ts,omitempty"`
}

type HelloPayload struct {
	Name       string `json:"name"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Version    string `json:"version"`
	ScreenW    int    `json:"screenW"`
	ScreenH    int    `json:"screenH"`
	Edge       string `json:"edge,omitempty"`
	SwapCmd    bool   `json:"swapCmd"`
	CapsToCtrl bool   `json:"capsToCtrl"`
}

type EnterPayload struct {
	Epoch uint64  `json:"epoch,omitempty"`
	NormX float64 `json:"nx"`
	NormY float64 `json:"ny"`
}

type LeavePayload struct {
	Epoch uint64 `json:"epoch,omitempty"`
}

type MouseMovePayload struct {
	Epoch uint64  `json:"epoch,omitempty"`
	NormX float64 `json:"nx"`
	NormY float64 `json:"ny"`
	DX    int32   `json:"dx,omitempty"`
	DY    int32   `json:"dy,omitempty"`
}

type MouseButtonPayload struct {
	Epoch  uint64 `json:"epoch,omitempty"`
	Button uint8  `json:"button"` // 1=left, 2=right, 3=middle
	Down   bool   `json:"down"`
}

type MouseWheelPayload struct {
	Epoch uint64 `json:"epoch,omitempty"`
	DX    int32  `json:"dx"`
	DY    int32  `json:"dy"`
}

type KeyEventPayload struct {
	Epoch     uint64 `json:"epoch,omitempty"`
	Code      string `json:"code"`      // canonical key name or platform code
	KeyCode   uint16 `json:"keyCode"`   // virtual key / mac keycode
	Modifiers uint16 `json:"modifiers"` // bitmask: 1=Shift, 2=Ctrl, 4=Alt, 8=Meta/Cmd
	Down      bool   `json:"down"`
	Repeat    bool   `json:"repeat"`
}

type ClipSyncPayload struct {
	Format string `json:"format"` // "text", "html", "png", "files"
	Hash   string `json:"hash"`   // SHA-256 hex for anti-echo
	Data   []byte `json:"data"`   // raw UTF-8, raw PNG bytes, or JSON []string for files
}

type FileOfferPayload struct {
	TransferID string `json:"transferId"`
	FileName   string `json:"fileName"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256"`
	SenderName string `json:"senderName"`
}

type FileAcceptPayload struct {
	TransferID string `json:"transferId"`
	Accepted   bool   `json:"accepted"`
	Reason     string `json:"reason,omitempty"`
}

type FileChunkPayload struct {
	TransferID string `json:"transferId"`
	Seq        uint32 `json:"seq"`
	Data       []byte `json:"data"`
}

type FileDonePayload struct {
	TransferID string `json:"transferId"`
	SHA256     string `json:"sha256"`
}

type PairInitPayload struct {
	DeviceName  string `json:"deviceName"`
	OS          string `json:"os"`
	ClientNonce []byte `json:"clientNonce"` // 32 bytes
}

type PairChallengePayload struct {
	PairID       string `json:"pairId"`
	ServerName   string `json:"serverName"`
	ServerOS     string `json:"serverOS"`
	ServerNonce  []byte `json:"serverNonce"` // 32 bytes
	ServerPub    []byte `json:"serverPub"`   // SPAKE2 Y (65B uncompressed P-256)
	ExpiresInSec int    `json:"expiresInSec"`
	MaxAttempts  int    `json:"maxAttempts"`
}

type PairProofPayload struct {
	PairID        string `json:"pairId"`
	Attempt       uint8  `json:"attempt"`
	ClientPub     []byte `json:"clientPub"`     // SPAKE2 X (65B uncompressed P-256)
	ClientConfirm []byte `json:"clientConfirm"` // 32B HMAC-SHA256
}

type PairResultPayload struct {
	PairID        string `json:"pairId"`
	OK            bool   `json:"ok"`
	ServerConfirm []byte `json:"serverConfirm,omitempty"` // 32B HMAC-SHA256
	AttemptsLeft  uint8  `json:"attemptsLeft"`
	Reason        string `json:"reason,omitempty"` // "wrong_code" | "locked" | "rejected" | "expired" | "busy"
}
