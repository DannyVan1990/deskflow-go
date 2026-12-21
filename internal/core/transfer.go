package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"deskflow-go/internal/clipboard"
	"deskflow-go/internal/filexfer"
	"deskflow-go/internal/protocol"
)

func (e *Engine) serveDataConn(conn net.Conn) {
	if tcp, ok := underlyingTCP(conn); ok {
		_ = tcp.SetWriteBuffer(512 * 1024)
		_ = tcp.SetReadBuffer(1024 * 1024)
	}
	e.dataMu.Lock()
	if e.dataConn != nil {
		_ = e.dataConn.Close()
	}
	e.dataConn = conn
	e.dataMu.Unlock()
	e.logger.Info("独立数据通道已建立（高速模式 + 键鼠延迟保护）")
	e.readDataLoop(conn)
}

func (e *Engine) readDataLoop(conn net.Conn) {
	defer func() {
		_ = conn.Close()
		e.dataMu.Lock()
		if e.dataConn == conn {
			e.dataConn = nil
		}
		e.dataMu.Unlock()
	}()
	for {
		frame, err := protocol.ReadFrame(conn, protocol.MaxDataFrameSize)
		if err != nil {
			return
		}
		switch frame.Type {
		case protocol.MsgClipSync:
			var p protocol.ClipSyncPayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				e.logger.Info("收到对端剪贴板 [%s] (%d 字节)", p.Format, len(p.Data))
				if err := e.clipWatcher.ApplyRemote(clipboard.Item{
					Format: p.Format,
					Data:   p.Data,
					Hash:   p.Hash,
				}); err != nil {
					e.logger.Warn("写入本地剪贴板失败: %v", err)
				}
			}
		case protocol.MsgFileOffer:
			var p protocol.FileOfferPayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				e.logger.Info("收到文件传输请求: %s (%d 字节)", p.FileName, p.Size)
				if err := e.fileMgr.StartReceive(p.TransferID, p.FileName, p.Size, p.SHA256); err != nil {
					e.logger.Error("无法接收文件 %s: %v", p.FileName, err)
				}
			}
		case protocol.MsgFileChunkBin:
			tid, _, chunk, err := protocol.DecodeFileChunkBin(frame.Payload)
			if err == nil {
				if err := e.fileMgr.WriteChunk(tid, chunk); err != nil {
					e.logger.Error("文件分块写入失败: %v", err)
				}
			}
		case protocol.MsgFileChunk:
			var p protocol.FileChunkPayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				if err := e.fileMgr.WriteChunk(p.TransferID, p.Data); err != nil {
					e.logger.Error("文件分块写入失败: %v", err)
				}
			}
		case protocol.MsgFileDone:
			var p protocol.FileDonePayload
			if err := json.Unmarshal(frame.Payload, &p); err == nil {
				if _, err := e.fileMgr.FinishReceive(p.TransferID, p.SHA256); err != nil {
					e.logger.Error("文件校验失败: %v", err)
				}
			}
		}
	}
}

func (e *Engine) withDataConn(fn func(net.Conn) error) error {
	e.dataMu.Lock()
	conn := e.dataConn
	if conn == nil {
		e.dataMu.Unlock()
		return errors.New("data channel not connected")
	}
	err := fn(conn)
	e.dataMu.Unlock()
	return err
}

func (e *Engine) sendData(msgType protocol.MsgType, v any) error {
	return e.withDataConn(func(conn net.Conn) error {
		return protocol.WriteJSON(conn, msgType, v, protocol.MaxDataFrameSize)
	})
}

func (e *Engine) sendDataRaw(msgType protocol.MsgType, payload []byte) error {
	return e.withDataConn(func(conn net.Conn) error {
		return protocol.WriteFrame(conn, msgType, payload, protocol.MaxDataFrameSize)
	})
}

func (e *Engine) onLocalClipboard(item clipboard.Item) {
	cfg := e.Config()
	if !cfg.ClipboardEnabled {
		return
	}
	// Local file Ctrl+C/Cmd+C stays strictly local (never auto-sends files to peer's inbox);
	// cross-machine file transfer is triggered explicitly via the drop box / file picker.
	if item.Format == clipboard.FormatFiles {
		return
	}

	if len(item.Data) > protocol.MaxDataFrameSize-4096 {
		e.logger.Info("大图剪贴板 [%s] (%d 字节)，正以文件流形式传输...", item.Format, len(item.Data))
		_ = e.SendFileBytes(fmt.Sprintf("screenshot_%s.png", time.Now().Format("20060102_150405")), item.Data)
		return
	}
	err := e.sendData(protocol.MsgClipSync, protocol.ClipSyncPayload{
		Format: item.Format,
		Hash:   item.Hash,
		Data:   item.Data,
	})
	if err == nil {
		e.logger.Info("已同步本地剪贴板 [%s] (%d 字节)", item.Format, len(item.Data))
	}
}

func (e *Engine) SendFile(path string) error {
	sha, size, err := filexfer.ComputeFileSHA256(path)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	name, err := filexfer.SanitizeFileName(path)
	if err != nil {
		return err
	}
	return e.streamFile(name, f, size, sha)
}

func (e *Engine) SendFileBytes(fileName string, data []byte) error {
	name, err := filexfer.SanitizeFileName(fileName)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	return e.streamFile(name, bytes.NewReader(data), int64(len(data)), sha)
}

func (e *Engine) streamFile(fileName string, r io.Reader, size int64, sha string) error {
	defer e.pacer.EnterTransfer()()
	id := filexfer.NewTransferID()
	cfg := e.Config()
	e.fileMgr.RecordSend(filexfer.TransferStatus{
		ID:         id,
		Direction:  "send",
		FileName:   fileName,
		TotalBytes: size,
		DoneBytes:  0,
		State:      "transferring",
	})
	if err := e.sendData(protocol.MsgFileOffer, protocol.FileOfferPayload{
		TransferID: id,
		FileName:   fileName,
		Size:       size,
		SHA256:     sha,
		SenderName: cfg.ComputerName,
	}); err != nil {
		e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, State: "error", Error: err.Error()})
		return err
	}

	ctx := context.Background()
	buf := make([]byte, filexfer.ChunkSize) // 16 KiB micro-chunks matching TLS 1.3 record size
	var seq uint32
	var sent int64
	lastUI := time.Now()
	for {
		n, err := r.Read(buf)
		if n > 0 {
			// Dynamic QoS Pacer: full speed when idle, yields & throttles smoothly while mouse/keyboard active
			if perr := e.pacer.Wait(ctx, n); perr != nil {
				return perr
			}
			pkt := protocol.EncodeFileChunkBin(id, seq, buf[:n])
			if werr := e.sendDataRaw(protocol.MsgFileChunkBin, pkt); werr != nil {
				e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, TotalBytes: size, DoneBytes: sent, State: "error", Error: werr.Error()})
				return werr
			}
			seq++
			sent += int64(n)
			if time.Since(lastUI) >= 60*time.Millisecond || sent == size {
				lastUI = time.Now()
				e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, TotalBytes: size, DoneBytes: sent, State: "transferring"})
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if err := e.sendData(protocol.MsgFileDone, protocol.FileDonePayload{
		TransferID: id,
		SHA256:     sha,
	}); err != nil {
		return err
	}
	e.fileMgr.RecordSend(filexfer.TransferStatus{ID: id, Direction: "send", FileName: fileName, TotalBytes: size, DoneBytes: sent, State: "done"})
	e.logger.Info("文件发送完成: %s (%d 字节)", fileName, sent)
	return nil
}
