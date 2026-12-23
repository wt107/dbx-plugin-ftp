package ftpclient

import (
	"bytes"
	"net"
	"strings"
	"sync"
	"time"
)

const maxRawLogLines = 300

// RawLogLine holds a single sanitized FTP control-channel line.
type RawLogLine struct {
	Time string `json:"time"`
	Dir  string `json:"dir"` // "send" | "recv"
	Line string `json:"line"`
}

type rawLogBuffer struct {
	mu    sync.Mutex
	lines []RawLogLine
}

func newRawLogBuffer() *rawLogBuffer {
	return &rawLogBuffer{lines: make([]RawLogLine, 0, 64)}
}

func (b *rawLogBuffer) add(dir, line string) {
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return
	}
	if dir == "send" && len(line) >= 4 && strings.EqualFold(line[:4], "PASS") {
		if len(line) > 4 && line[4] == ' ' {
			line = "PASS ***"
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines = append(b.lines, RawLogLine{
		Time: time.Now().Format("15:04:05"),
		Dir:  dir,
		Line: line,
	})
	if len(b.lines) > maxRawLogLines {
		b.lines = b.lines[len(b.lines)-maxRawLogLines:]
	}
}

func (b *rawLogBuffer) snapshot() []RawLogLine {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]RawLogLine, len(b.lines))
	copy(out, b.lines)
	return out
}

func (b *rawLogBuffer) clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines = b.lines[:0]
}

// loggingConn wraps an FTP control connection to capture sanitized commands and replies.
type loggingConn struct {
	net.Conn
	buf  *rawLogBuffer
	rmu  sync.Mutex
	wmu  sync.Mutex
	rbuf bytes.Buffer
	wbuf bytes.Buffer
}

func wrapLoggingConn(c net.Conn, buf *rawLogBuffer) net.Conn {
	if buf == nil || c == nil {
		return c
	}
	return &loggingConn{Conn: c, buf: buf}
}

func (lc *loggingConn) Read(p []byte) (int, error) {
	n, err := lc.Conn.Read(p)
	if n > 0 {
		lc.rmu.Lock()
		lc.rbuf.Write(p[:n])
		for {
			line, lerr := lc.rbuf.ReadString('\n')
			if lerr != nil {
				lc.rbuf.WriteString(line)
				break
			}
			lc.buf.add("recv", line)
		}
		lc.rmu.Unlock()
	}
	return n, err
}

func (lc *loggingConn) Write(p []byte) (int, error) {
	n, err := lc.Conn.Write(p)
	if n > 0 {
		lc.wmu.Lock()
		lc.wbuf.Write(p[:n])
		for {
			line, lerr := lc.wbuf.ReadString('\n')
			if lerr != nil {
				lc.wbuf.WriteString(line)
				break
			}
			lc.buf.add("send", line)
		}
		lc.wmu.Unlock()
	}
	return n, err
}
