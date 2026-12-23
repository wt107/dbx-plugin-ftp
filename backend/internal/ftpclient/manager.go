package ftpclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jlaffaye/ftp"
)

const (
	DefaultMaxTextBytes   = 1 * 1024 * 1024 // 1 MiB
	// Base64 expands bytes by 4/3; keep raw limit at 5 MiB so JSON stays under SDK's 8 MiB frame cap.
	DefaultMaxBase64Bytes = 5 * 1024 * 1024 // 5 MiB
)

// Entry represents a normalized remote file or directory entry.
type Entry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Type    string `json:"type"` // "file" | "dir" | "symlink"
	Size    uint64 `json:"size"`
	ModTime string `json:"modTime,omitempty"`
	Target  string `json:"target,omitempty"`
}

type session struct {
	mu               sync.Mutex
	config           Config
	conn             *ftp.ServerConn
	homeDir          string
	detectedProtocol string
	listStrategy     string
	fromCache        bool
	lastOK           time.Time
	rawLog           *rawLogBuffer
}

// ListResult carries normalized entries plus lightweight diagnostics so empty
// listings from broken MLSD/LIST dialects are clearly distinguishable from real empty folders.
type ListResult struct {
	Entries   []Entry  `json:"entries"`
	Path      string   `json:"path"`
	Strategy  string   `json:"strategy"`
	ServerPWD string   `json:"pwd"`
	Trace     []string `json:"trace,omitempty"`
}

// Manager keeps active FTP/FTPS sessions keyed by DBX connectionId.
type Manager struct {
	mu       sync.RWMutex
	sessions map[string]*session
	store    *Store
	cancelMu sync.Mutex
	cancels  map[string]context.CancelFunc
}

func NewManager() *Manager {
	return NewManagerWithStore(NewStore(""))
}

func NewManagerWithStore(store *Store) *Manager {
	if store == nil {
		store = NewStore("")
	}
	return &Manager{
		sessions: make(map[string]*session),
		store:    store,
		cancels:  make(map[string]context.CancelFunc),
	}
}

func (m *Manager) registerTransfer(transferID string) (context.Context, func()) {
	if strings.TrimSpace(transferID) == "" {
		return context.Background(), func() {}
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancelMu.Lock()
	m.cancels[transferID] = cancel
	m.cancelMu.Unlock()
	return ctx, func() {
		cancel()
		m.cancelMu.Lock()
		delete(m.cancels, transferID)
		m.cancelMu.Unlock()
	}
}

// CancelTransfer cancels an in-flight upload or download by transferId.
func (m *Manager) CancelTransfer(transferID string) bool {
	m.cancelMu.Lock()
	cancel, ok := m.cancels[transferID]
	m.cancelMu.Unlock()
	if ok && cancel != nil {
		cancel()
		return true
	}
	return false
}

// RawLogs returns the sanitized FTP control-channel command/reply log for a session.
func (m *Manager) RawLogs(connectionID string) []RawLogLine {
	m.mu.RLock()
	s := m.sessions[connectionID]
	m.mu.RUnlock()
	if s == nil || s.rawLog == nil {
		return []RawLogLine{}
	}
	return s.rawLog.snapshot()
}

// ClearRawLogs clears the in-memory raw FTP command/reply ring buffer for a session.
func (m *Manager) ClearRawLogs(connectionID string) {
	m.mu.RLock()
	s := m.sessions[connectionID]
	m.mu.RUnlock()
	if s != nil && s.rawLog != nil {
		s.rawLog.clear()
	}
}

func (m *Manager) Store() *Store {
	return m.store
}

func dial(cfg Config) (*ftp.ServerConn, error) {
	conn, _, err := dialWithAutoLoginEncoding(cfg, nil)
	return conn, err
}

func dialWithAutoLoginEncoding(cfg Config, rawLog *rawLogBuffer) (*ftp.ServerConn, string, error) {
	timeout := cfg.Timeout()
	baseDialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	tlsCfg := cfg.BuildTLSConfig()

	opts := []ftp.DialOption{
		ftp.DialWithTimeout(timeout),
		// Do NOT enable DialWithForceListHidden(true): many Windows IIS / Serv-U /
		// embedded FTP servers reject `LIST -a` with 550 or return an empty listing.
	}

	if cfg.DisableMLSD {
		opts = append(opts, ftp.DialWithDisabledMLSD(true))
	}

	if cfg.DisableEPSV {
		opts = append(opts, ftp.DialWithDisabledEPSV(true))
	}

	if cfg.Encoding != EncodingUTF8 {
		opts = append(opts, ftp.DialWithDisabledUTF8(true))
	}

	dialAddr := func(network, address string) (net.Conn, error) {
		if cfg.IgnorePASVIP {
			if _, port, err := net.SplitHostPort(address); err == nil {
				address = net.JoinHostPort(cfg.Host, port)
			}
		}
		return baseDialer.Dial(network, address)
	}

	// Track the very first dial as the control socket instead of brittle address string comparison.
	var controlDialed atomic.Bool
	switch cfg.Protocol {
	case ProtocolFTPSExplicit:
		opts = append(opts, ftp.DialWithDialFunc(func(network, address string) (net.Conn, error) {
			raw, err := dialAddr(network, address)
			if err != nil {
				return nil, err
			}
			// Control connection starts plain and is upgraded via AUTH TLS by jlaffaye/ftp.
			// Data connections bypass jlaffaye/ftp's tlsConfig branch when dialFunc is set,
			// so wrap them in lazy tls.Client here.
			if controlDialed.CompareAndSwap(false, true) {
				return wrapLoggingConn(raw, rawLog), nil
			}
			return tls.Client(raw, tlsCfg), nil
		}))
		opts = append(opts, ftp.DialWithExplicitTLS(tlsCfg))
	case ProtocolFTPSImplicit:
		opts = append(opts, ftp.DialWithDialFunc(func(network, address string) (net.Conn, error) {
			raw, err := dialAddr(network, address)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(raw, tlsCfg)
			if controlDialed.CompareAndSwap(false, true) {
				return wrapLoggingConn(tc, rawLog), nil
			}
			// Return lazy tls.Client so handshake happens after the server accepts the data socket.
			return tc, nil
		}))
		opts = append(opts, ftp.DialWithTLS(tlsCfg))
	default:
		opts = append(opts, ftp.DialWithDialFunc(func(network, address string) (net.Conn, error) {
			raw, err := dialAddr(network, address)
			if err != nil {
				return nil, err
			}
			if controlDialed.CompareAndSwap(false, true) {
				return wrapLoggingConn(raw, rawLog), nil
			}
			return raw, nil
		}))
	}

	conn, err := ftp.Dial(cfg.Address(), opts...)
	if err != nil {
		return nil, cfg.Encoding, sanitizeError(err, cfg.Password)
	}

	usedEnc := cfg.Encoding
	userWire := EncodeRemote(cfg.Username, usedEnc)
	passWire := EncodeRemote(cfg.Password, usedEnc)
	if err := conn.Login(userWire, passWire); err != nil {
		// If login failed with non-ASCII username/password under UTF-8, automatically
		// retry once with GB18030 (common on Chinese Windows FTP servers).
		if usedEnc == EncodingUTF8 && (hasNonASCII(cfg.Username) || hasNonASCII(cfg.Password)) {
			gbkUser := EncodeRemote(cfg.Username, EncodingGB18030)
			gbkPass := EncodeRemote(cfg.Password, EncodingGB18030)
			if err2 := conn.Login(gbkUser, gbkPass); err2 == nil {
				return conn, EncodingGB18030, nil
			}
		}
		_ = conn.Quit()
		return nil, usedEnc, sanitizeError(err, cfg.Password)
	}

	return conn, usedEnc, nil
}

func sanitizeError(err error, secret string) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if secret != "" {
		msg = strings.ReplaceAll(msg, "PASS "+secret, "PASS ***")
		msg = strings.ReplaceAll(msg, "pass "+secret, "pass ***")
	}
	// Avoid mangling error messages when a password is a tiny substring like "p".
	if len(secret) >= 4 {
		msg = strings.ReplaceAll(msg, secret, "***")
	}
	return fmt.Errorf("%s", msg)
}

func isCertError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "x509:") ||
		strings.Contains(s, "certificate") ||
		strings.Contains(s, "unknown authority")
}

func (m *Manager) dialResolved(cfg Config, rawLog *rawLogBuffer) (*ftp.ServerConn, EndpointProfile, bool, error) {
	endpoint := cfg.ProfileKey()

	// Explicit protocol choice: connect directly and remember its full profile.
	if cfg.Protocol != ProtocolAuto {
		conn, usedEnc, err := dialWithAutoLoginEncoding(cfg, rawLog)
		if err != nil {
			return nil, EndpointProfile{Protocol: cfg.Protocol, Encoding: usedEnc}, false, err
		}
		homeDir := "/"
		if pwd, pwdErr := conn.CurrentDir(); pwdErr == nil && strings.TrimSpace(pwd) != "" {
			usedEnc = DetectWireEncoding(pwd, usedEnc)
			homeDir = NormalizeRemotePath(DecodeRemote(pwd, usedEnc))
		}
		prof := EndpointProfile{
			Protocol:     cfg.Protocol,
			Encoding:     usedEnc,
			DisableMLSD:  cfg.DisableMLSD,
			DisableEPSV:  cfg.DisableEPSV,
			IgnorePASVIP: cfg.IgnorePASVIP,
			HomeDir:      homeDir,
		}
		m.store.SetProfile(endpoint, prof)
		return conn, prof, false, nil
	}

	// Auto mode: try cached EndpointProfile first (protocol + encoding + PASV/MLSD/EPSV flags).
	if cached, ok := m.store.GetProfile(endpoint); ok {
		tryCfg := cfg
		tryCfg.Protocol = cached.Protocol
		tryCfg.DisableMLSD = cached.DisableMLSD
		tryCfg.DisableEPSV = cached.DisableEPSV
		tryCfg.IgnorePASVIP = cached.IgnorePASVIP
		if cached.Encoding != "" && (cfg.Encoding == "" || cfg.Encoding == EncodingUTF8) {
			tryCfg.Encoding = cached.Encoding
		}
		conn, usedEnc, err := dialWithAutoLoginEncoding(tryCfg, rawLog)
		if err == nil {
			cached.Encoding = usedEnc
			return conn, cached, true, nil
		}
		if isCertError(err) {
			return nil, cached, true, fmt.Errorf("检测到服务器支持 %s 加密，但证书不受信任（可能是内网自签名证书），请在连接设置中勾选「信任自签名证书」后重试：%w", strings.ToUpper(cached.Protocol), err)
		}
		// Cached profile stopped working (e.g. server changed); clear cache and re-probe.
		m.store.DeleteProtocol(endpoint)
	}

	// Probe order: port 990 prefers implicit TLS; others prefer explicit FTPS -> plain FTP -> implicit TLS.
	order := []string{ProtocolFTPSExplicit, ProtocolFTP, ProtocolFTPSImplicit}
	if cfg.Port == 990 {
		order = []string{ProtocolFTPSImplicit, ProtocolFTPSExplicit, ProtocolFTP}
	}

	var lastErr error
	for _, proto := range order {
		// Always probe with RFC 959 safe defaults (DisableMLSD=true, DisableEPSV=true).
		tryCfg := cfg
		tryCfg.Protocol = proto
		tryCfg.DisableMLSD = true
		tryCfg.DisableEPSV = true
		conn, usedEnc, err := dialWithAutoLoginEncoding(tryCfg, rawLog)
		if err != nil {
			if isCertError(err) {
				// Never silently downgrade to plaintext FTP when a server speaks FTPS with a self-signed cert.
				return nil, EndpointProfile{Protocol: proto, Encoding: usedEnc}, false, fmt.Errorf("检测到服务器支持 %s 加密，但证书不受信任（可能是内网自签名证书），请在连接设置中勾选「信任自签名证书」后重试：%w", strings.ToUpper(proto), err)
			}
			lastErr = err
			continue
		}

		// Probe real login PWD and verify data-channel (PASV vs IgnorePASVIP) works once.
		homeDir := "/"
		if pwd, pwdErr := conn.CurrentDir(); pwdErr == nil && strings.TrimSpace(pwd) != "" {
			usedEnc = DetectWireEncoding(pwd, usedEnc)
			homeDir = NormalizeRemotePath(DecodeRemote(pwd, usedEnc))
		}
		listStrategy := "list"
		ignorePASV := tryCfg.IgnorePASVIP
		if entries, listErr := conn.List(""); listErr != nil || len(entries) == 0 {
			finalListErr := listErr
			if listErr != nil && !ignorePASV {
				// NAT / dual-NIC servers often return an unreachable internal IP in PASV.
				altCfg := tryCfg
				altCfg.Encoding = usedEnc
				altCfg.IgnorePASVIP = true
				if altConn, altEnc, altErr := dialWithAutoLoginEncoding(altCfg, rawLog); altErr == nil {
					if _, altListErr := altConn.List(""); altListErr == nil {
						_ = conn.Quit()
						conn = altConn
						usedEnc = altEnc
						ignorePASV = true
						finalListErr = nil
					} else {
						_ = altConn.Quit()
					}
				}
			}
			if finalListErr != nil {
				listStrategy = "nlst-fallback"
			}
		}

		prof := EndpointProfile{
			Protocol:     proto,
			Encoding:     usedEnc,
			DisableMLSD:  true,
			DisableEPSV:  true,
			IgnorePASVIP: ignorePASV,
			ListStrategy: listStrategy,
			HomeDir:      homeDir,
		}
		m.store.SetProfile(endpoint, prof)
		return conn, prof, false, nil
	}
	return nil, EndpointProfile{Protocol: ProtocolAuto, Encoding: cfg.Encoding}, false, lastErr
}

func (m *Manager) Test(cfg Config) (map[string]any, error) {
	start := time.Now()
	conn, prof, fromCache, err := m.dialResolved(cfg, nil)
	if err != nil {
		m.store.AppendLog(LogEntry{Action: "test", Target: cfg.LogicalAddress(), Status: "error", Duration: time.Since(start).Milliseconds(), Message: err.Error()})
		return nil, err
	}
	defer func() { _ = conn.Quit() }()

	if err := conn.NoOp(); err != nil {
		serr := sanitizeError(err, cfg.Password)
		m.store.AppendLog(LogEntry{Action: "test", Target: cfg.LogicalAddress(), Status: "error", Duration: time.Since(start).Milliseconds(), Message: serr.Error()})
		return nil, serr
	}
	latency := time.Since(start).Milliseconds()
	cacheTag := ""
	if fromCache {
		cacheTag = " (cached)"
	}
	msg := fmt.Sprintf("Connected via %s%s (%s) to %s (%d ms)", strings.ToUpper(prof.Protocol), cacheTag, prof.Encoding, cfg.LogicalAddress(), latency)
	m.store.AppendLog(LogEntry{Action: "test", Target: cfg.LogicalAddress(), Status: "ok", Duration: latency, Message: msg})

	return map[string]any{
		"success":          true,
		"message":          msg,
		"latencyMs":        latency,
		"protocol":         prof.Protocol,
		"detectedProtocol": prof.Protocol,
		"encoding":         prof.Encoding,
		"fromCache":        fromCache,
		"address":          cfg.LogicalAddress(),
	}, nil
}

func (m *Manager) Connect(cfg Config) (map[string]any, error) {
	start := time.Now()
	if cfg.ID == "" {
		return nil, fmt.Errorf("missing connection id")
	}
	rawLog := newRawLogBuffer()
	conn, prof, fromCache, err := m.dialResolved(cfg, rawLog)
	if err != nil {
		m.store.AppendLog(LogEntry{Action: "connect", Target: cfg.LogicalAddress(), Status: "error", Duration: time.Since(start).Milliseconds(), Message: err.Error()})
		return nil, err
	}

	// Preserve auto-detected flags (IgnorePASVIP / DisableMLSD / DisableEPSV / Encoding / ListStrategy).
	cfg.Protocol = prof.Protocol
	cfg.Encoding = prof.Encoding
	cfg.DisableMLSD = prof.DisableMLSD
	cfg.DisableEPSV = prof.DisableEPSV
	cfg.IgnorePASVIP = prof.IgnorePASVIP

	homeDir := prof.HomeDir
	if homeDir == "" {
		homeDir = "/"
	}
	if pwd, pwdErr := conn.CurrentDir(); pwdErr == nil && strings.TrimSpace(pwd) != "" {
		if detectedEnc := DetectWireEncoding(pwd, cfg.Encoding); detectedEnc != cfg.Encoding {
			cfg.Encoding = detectedEnc
			prof.Encoding = detectedEnc
		}
		homeDir = NormalizeRemotePath(DecodeRemote(pwd, cfg.Encoding))
		prof.HomeDir = homeDir
	}
	m.store.SetProfile(cfg.ProfileKey(), prof)

	resolved := prof.Protocol
	m.mu.Lock()
	old := m.sessions[cfg.ID]
	m.sessions[cfg.ID] = &session{
		config:           cfg,
		conn:             conn,
		homeDir:          homeDir,
		detectedProtocol: resolved,
		listStrategy:     prof.ListStrategy,
		fromCache:        fromCache,
		lastOK:           time.Now(),
		rawLog:           rawLog,
	}
	m.mu.Unlock()

	if old != nil {
		old.mu.Lock()
		if old.conn != nil {
			_ = old.conn.Quit()
		}
		old.mu.Unlock()
	}

	info := cfg.SanitizedInfo()
	info["homeDir"] = homeDir
	info["detectedProtocol"] = resolved
	info["fromCache"] = fromCache
	info["profileKey"] = cfg.ProfileKey()

	m.store.AppendLog(LogEntry{
		Action:   "connect",
		Target:   cfg.LogicalAddress(),
		Status:   "ok",
		Duration: time.Since(start).Milliseconds(),
		Message:  fmt.Sprintf("%s · PWD=%s · cache=%v", strings.ToUpper(resolved), homeDir, fromCache),
	})

	return map[string]any{
		"success": true,
		"info":    info,
	}, nil
}

func (m *Manager) Disconnect(connectionID string) error {
	m.mu.Lock()
	s := m.sessions[connectionID]
	delete(m.sessions, connectionID)
	m.mu.Unlock()

	if s != nil {
		s.mu.Lock()
		addr := s.config.Address()
		if s.conn != nil {
			_ = s.conn.Quit()
			s.conn = nil
		}
		s.mu.Unlock()
		m.store.AppendLog(LogEntry{Action: "disconnect", Target: addr, Status: "ok"})
	}
	return nil
}

func (m *Manager) SessionInfo(connectionID string) (map[string]any, bool) {
	m.mu.RLock()
	s := m.sessions[connectionID]
	m.mu.RUnlock()
	if s == nil {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	info := s.config.SanitizedInfo()
	info["homeDir"] = s.homeDir
	info["detectedProtocol"] = s.detectedProtocol
	info["fromCache"] = s.fromCache
	return info, s.conn != nil
}

func (m *Manager) withSession(connectionID string, fn func(conn *ftp.ServerConn, cfg Config) error) error {
	m.mu.RLock()
	s := m.sessions[connectionID]
	m.mu.RUnlock()
	if s == nil {
		return fmt.Errorf("not connected (connectionId=%s)", connectionID)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	needDial := s.conn == nil
	if !needDial && time.Since(s.lastOK) > 5*time.Second {
		if s.conn.NoOp() != nil {
			needDial = true
		}
	}
	if needDial {
		if s.conn != nil {
			_ = s.conn.Quit()
		}
		reconn, usedEnc, err := dialWithAutoLoginEncoding(s.config, s.rawLog)
		if err != nil {
			return fmt.Errorf("reconnect failed: %w", err)
		}
		s.conn = reconn
		s.config.Encoding = usedEnc
	}

	err := fn(s.conn, s.config)
	if err == nil {
		s.lastOK = time.Now()
	}
	return sanitizeError(err, s.config.Password)
}

func (m *Manager) List(connectionID, remotePath string) ([]Entry, string, error) {
	res, err := m.ListDetailed(connectionID, remotePath)
	return res.Entries, res.Path, err
}

func (m *Manager) ListDetailed(connectionID, remotePath string) (ListResult, error) {
	normalized := NormalizeRemotePath(remotePath)
	isRootRequest := strings.TrimSpace(remotePath) == "" || strings.TrimSpace(remotePath) == "/"
	res := ListResult{Path: normalized, Entries: []Entry{}, Strategy: "list", Trace: []string{}}
	var upgradedEnc string

	err := m.withSession(connectionID, func(conn *ftp.ServerConn, cfg Config) error {
		rawPWD, pwdErr := conn.CurrentDir()
		hasOrigPWD := pwdErr == nil && strings.TrimSpace(rawPWD) != ""
		origPWDWire := rawPWD
		serverPWD := "/"
		if hasOrigPWD {
			// Auto-upgrade session encoding to GB18030 if server PWD contains non-UTF-8 bytes.
			if detected := DetectWireEncoding(rawPWD, cfg.Encoding); detected != cfg.Encoding {
				cfg.Encoding = detected
				upgradedEnc = detected
			}
			serverPWD = NormalizeRemotePath(DecodeRemote(rawPWD, cfg.Encoding))
			res.Trace = append(res.Trace, fmt.Sprintf("PWD=%q(enc=%s)", serverPWD, cfg.Encoding))
		} else if pwdErr != nil {
			res.Trace = append(res.Trace, fmt.Sprintf("PWD err=%v", pwdErr))
		}
		res.ServerPWD = serverPWD

		wirePath := EncodeRemote(normalized, cfg.Encoding)
		if isRootRequest && hasOrigPWD {
			res.Path = serverPWD
			normalized = serverPWD
			wirePath = origPWDWire
		}

		restorePWD := func(changed bool) {
			if changed && hasOrigPWD {
				_ = conn.ChangeDir(origPWDWire)
			}
		}

		// Helper to try a LIST variant and record trace.
		tryList := func(label, arg string) ([]*ftp.Entry, error) {
			entries, err := conn.List(arg)
			if err != nil {
				res.Trace = append(res.Trace, fmt.Sprintf("%s err=%v", label, err))
				return nil, err
			}
			res.Trace = append(res.Trace, fmt.Sprintf("%s ok(%d)", label, len(entries)))
			return entries, nil
		}

		// Helper to try an NLST variant and record trace.
		tryNLST := func(label, arg string) ([]string, error) {
			names, err := conn.NameList(arg)
			if err != nil {
				res.Trace = append(res.Trace, fmt.Sprintf("%s err=%v", label, err))
				return nil, err
			}
			res.Trace = append(res.Trace, fmt.Sprintf("%s ok(%d)", label, len(names)))
			return names, nil
		}

		var rawEntries []*ftp.Entry
		var lastErr error
		strategy := ""

		atCurrent := isRootRequest || (hasOrigPWD && normalized == serverPWD)

		if atCurrent {
			// Safest order for Windows IIS / Serv-U / restricted virtual roots:
			// never force `LIST /` or `CWD /` when we are already at the login directory.
			if e, err := tryList("LIST", ""); err == nil && len(e) > 0 {
				rawEntries = e
				strategy = "list-cwd"
			} else if err != nil {
				lastErr = err
			}
			if len(rawEntries) == 0 {
				if e, err := tryList("LIST .", "."); err == nil && len(e) > 0 {
					rawEntries = e
					lastErr = nil
					strategy = "list-dot"
				} else if err != nil && lastErr == nil {
					lastErr = err
				}
			}
			if len(rawEntries) == 0 && hasOrigPWD {
				if e, err := tryList("LIST "+origPWDWire, origPWDWire); err == nil && len(e) > 0 {
					rawEntries = e
					lastErr = nil
					strategy = "list-pwd"
				} else if err != nil && lastErr == nil {
					lastErr = err
				}
			}
		} else {
			// Subdirectory or explicit non-PWD path: prefer CWD + bare LIST first, then LIST <path>.
			changed := false
			if cwdErr := conn.ChangeDir(wirePath); cwdErr == nil {
				changed = true
				res.Trace = append(res.Trace, fmt.Sprintf("CWD %q ok", normalized))
			} else {
				res.Trace = append(res.Trace, fmt.Sprintf("CWD %q err=%v", normalized, cwdErr))
				lastErr = cwdErr
			}
			if changed {
				if e, err := tryList("LIST", ""); err == nil && len(e) > 0 {
					rawEntries = e
					lastErr = nil
					strategy = "cwd-list"
				} else if err != nil {
					lastErr = err
				}
				if len(rawEntries) == 0 {
					if e, err := tryList("LIST .", "."); err == nil && len(e) > 0 {
						rawEntries = e
						lastErr = nil
						strategy = "cwd-list-dot"
					} else if err != nil && lastErr == nil {
						lastErr = err
					}
				}
				restorePWD(true)
			}
			if len(rawEntries) == 0 {
				if e, err := tryList("LIST "+normalized, wirePath); err == nil && len(e) > 0 {
					rawEntries = e
					lastErr = nil
					strategy = "list-path"
				} else if err != nil && lastErr == nil {
					lastErr = err
				}
			}
		}

		// Final fallback: NLST (filenames only) + dir detection via CWD/SIZE.
		if len(rawEntries) == 0 {
			var names []string
			var nerr error
			if atCurrent {
				names, nerr = tryNLST("NLST", "")
				if nerr != nil || len(names) == 0 {
					if n2, e2 := tryNLST("NLST .", "."); e2 == nil && len(n2) > 0 {
						names, nerr = n2, nil
					}
				}
				if (nerr != nil || len(names) == 0) && hasOrigPWD {
					if n3, e3 := tryNLST("NLST "+origPWDWire, origPWDWire); e3 == nil && len(n3) > 0 {
						names, nerr = n3, nil
					}
				}
			} else {
				changed := false
				if cwdErr := conn.ChangeDir(wirePath); cwdErr == nil {
					changed = true
				}
				if changed {
					names, nerr = tryNLST("NLST", "")
					restorePWD(true)
				}
				if nerr != nil || len(names) == 0 {
					if n2, e2 := tryNLST("NLST "+normalized, wirePath); e2 == nil && len(n2) > 0 {
						names, nerr = n2, nil
					}
				}
			}

			if nerr == nil && len(names) > 0 {
				// Auto-detect GB18030 if any filename returned by NLST contains non-UTF-8 bytes.
				for _, rawName := range names {
					if detected := DetectWireEncoding(rawName, cfg.Encoding); detected != cfg.Encoding {
						cfg.Encoding = detected
						upgradedEnc = detected
						break
					}
				}
				entries := make([]Entry, 0, len(names))
				for _, rawName := range names {
					name := DecodeRemote(rawName, cfg.Encoding)
					hadTrailingSlash := strings.HasSuffix(name, "/") || strings.HasSuffix(name, "\\")
					name = strings.TrimRight(name, "/\\")
					if idx := strings.LastIndexAny(name, "/\\"); idx >= 0 {
						name = name[idx+1:]
					}
					if name == "." || name == ".." || name == "" {
						continue
					}
					fullPath := JoinRemotePath(normalized, name)
					fullWire := EncodeRemote(fullPath, cfg.Encoding)
					kind := "file"
					var size uint64
					if hadTrailingSlash {
						kind = "dir"
					} else if sz, szErr := conn.FileSize(fullWire); szErr == nil && sz >= 0 {
						size = uint64(sz)
					} else if cwdErr := conn.ChangeDir(fullWire); cwdErr == nil {
						kind = "dir"
						if hasOrigPWD {
							if err := conn.ChangeDir(origPWDWire); err != nil {
								res.Trace = append(res.Trace, fmt.Sprintf("restorePWD err=%v (stop subdir probe)", err))
								entries = append(entries, Entry{
									Name: name,
									Path: fullPath,
									Type: kind,
									Size: size,
								})
								break
							}
						}
					}
					entries = append(entries, Entry{
						Name: name,
						Path: fullPath,
						Type: kind,
						Size: size,
					})
				}
				res.Entries = entries
				res.Strategy = "nlst"
				return nil
			}
			// Safety net: if navigating to a non-ASCII path failed under utf-8, retry once with gb18030.
			if !atCurrent && cfg.Encoding == EncodingUTF8 && hasNonASCII(normalized) {
				gbkWire := EncodeRemote(normalized, EncodingGB18030)
				if cwdErr := conn.ChangeDir(gbkWire); cwdErr == nil {
					res.Trace = append(res.Trace, fmt.Sprintf("CWD(gb18030) %q ok", normalized))
					e, err := tryList("LIST(gb18030)", "")
					restorePWD(true)
					if err == nil {
						cfg.Encoding = EncodingGB18030
						upgradedEnc = EncodingGB18030
						rawEntries = e
						lastErr = nil
						strategy = "cwd-list-gb18030"
					}
				} else {
					res.Trace = append(res.Trace, fmt.Sprintf("CWD(gb18030) %q err=%v", normalized, cwdErr))
				}
			}
			if len(rawEntries) == 0 && strategy != "cwd-list-gb18030" {
				if lastErr != nil {
					return fmt.Errorf("%v | trace: %s", lastErr, strings.Join(res.Trace, " -> "))
				}
				res.Strategy = "empty-after-fallbacks"
				return nil
			}
		}

		// Auto-detect GB18030 if any filename returned by LIST contains non-UTF-8 bytes.
		for _, item := range rawEntries {
			if detected := DetectWireEncoding(item.Name, cfg.Encoding); detected != cfg.Encoding {
				cfg.Encoding = detected
				upgradedEnc = detected
				break
			}
		}

		res.Strategy = strategy
		entries := make([]Entry, 0, len(rawEntries))
		for _, item := range rawEntries {
			name := DecodeRemote(item.Name, cfg.Encoding)
			if name == "." || name == ".." || name == "" {
				continue
			}
			kind := "file"
			switch item.Type {
			case ftp.EntryTypeFolder:
				kind = "dir"
			case ftp.EntryTypeLink:
				kind = "symlink"
			}
			mod := ""
			if !item.Time.IsZero() {
				mod = item.Time.Format(time.RFC3339)
			}
			entries = append(entries, Entry{
				Name:    name,
				Path:    JoinRemotePath(normalized, name),
				Type:    kind,
				Size:    item.Size,
				ModTime: mod,
				Target:  DecodeRemote(item.Target, cfg.Encoding),
			})
		}
		res.Entries = entries
		return nil
	})
	if err != nil {
		return res, err
	}

	if upgradedEnc != "" {
		m.mu.RLock()
		sess := m.sessions[connectionID]
		m.mu.RUnlock()
		if sess != nil {
			sess.mu.Lock()
			sess.config.Encoding = upgradedEnc
			sess.homeDir = res.ServerPWD
			sess.listStrategy = res.Strategy
			profile := EndpointProfile{
				Protocol:     sess.config.Protocol,
				Encoding:     upgradedEnc,
				DisableMLSD:  sess.config.DisableMLSD,
				DisableEPSV:  sess.config.DisableEPSV,
				IgnorePASVIP: sess.config.IgnorePASVIP,
				ListStrategy: sess.listStrategy,
				HomeDir:      res.ServerPWD,
			}
			key := sess.config.ProfileKey()
			sess.mu.Unlock()
			m.store.SetProfile(key, profile)
		}
	}

	sort.Slice(res.Entries, func(i, j int) bool {
		if res.Entries[i].Type == "dir" && res.Entries[j].Type != "dir" {
			return true
		}
		if res.Entries[i].Type != "dir" && res.Entries[j].Type == "dir" {
			return false
		}
		return strings.ToLower(res.Entries[i].Name) < strings.ToLower(res.Entries[j].Name)
	})

	return res, nil
}

// Diagnose runs a read-only probe suite on the active connection and returns raw step results.
func (m *Manager) Diagnose(connectionID string) (map[string]any, error) {
	steps := []string{}
	info := map[string]any{}
	err := m.withSession(connectionID, func(conn *ftp.ServerConn, cfg Config) error {
		info = cfg.SanitizedInfo()
		if pwd, err := conn.CurrentDir(); err == nil {
			steps = append(steps, fmt.Sprintf("PWD => %q", DecodeRemote(pwd, cfg.Encoding)))
		} else {
			steps = append(steps, fmt.Sprintf("PWD => ERROR: %v", err))
		}
		for _, probe := range []struct {
			label string
			arg   string
			nlst  bool
		}{
			{"LIST (no arg)", "", false},
			{"LIST .", ".", false},
			{"LIST /", "/", false},
			{"NLST (no arg)", "", true},
			{"NLST /", "/", true},
		} {
			if probe.nlst {
				names, err := conn.NameList(probe.arg)
				if err != nil {
					steps = append(steps, fmt.Sprintf("%s => ERROR: %v", probe.label, err))
				} else {
					steps = append(steps, fmt.Sprintf("%s => OK (%d items)", probe.label, len(names)))
				}
			} else {
				entries, err := conn.List(probe.arg)
				if err != nil {
					steps = append(steps, fmt.Sprintf("%s => ERROR: %v", probe.label, err))
				} else {
					steps = append(steps, fmt.Sprintf("%s => OK (%d items)", probe.label, len(entries)))
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"info":  info,
		"steps": steps,
	}, nil
}

func (m *Manager) Mkdir(connectionID, remotePath string) error {
	normalized := NormalizeRemotePath(remotePath)
	return m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		return conn.MakeDir(EncodeRemote(normalized, enc))
	})
}

func (m *Manager) Rename(connectionID, fromPath, toPath string) error {
	from := NormalizeRemotePath(fromPath)
	to := NormalizeRemotePath(toPath)
	return m.withSessionAndAutoGBK(connectionID, []string{from, to}, func(conn *ftp.ServerConn, enc string) error {
		return conn.Rename(EncodeRemote(from, enc), EncodeRemote(to, enc))
	})
}

func (m *Manager) Delete(connectionID, remotePath string, isDir, recursive bool) error {
	normalized := NormalizeRemotePath(remotePath)
	if normalized == "/" {
		return fmt.Errorf("refusing to delete root directory")
	}
	return m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		wirePath := EncodeRemote(normalized, enc)
		if !isDir {
			return conn.Delete(wirePath)
		}
		if recursive {
			return conn.RemoveDirRecur(wirePath)
		}
		return conn.RemoveDir(wirePath)
	})
}

func isFTPPathError(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "550") || strings.Contains(s, "553") || strings.Contains(s, "501") || strings.Contains(s, "No such file")
}

func (m *Manager) withSessionAndAutoGBK(connectionID string, paths []string, op func(conn *ftp.ServerConn, enc string) error) error {
	anyNonASCII := false
	for _, p := range paths {
		if hasNonASCII(p) {
			anyNonASCII = true
			break
		}
	}
	var upgraded bool
	err := m.withSession(connectionID, func(conn *ftp.ServerConn, cfg Config) error {
		opErr := op(conn, cfg.Encoding)
		if opErr != nil && cfg.Encoding == EncodingUTF8 && anyNonASCII && isFTPPathError(opErr) {
			if retryErr := op(conn, EncodingGB18030); retryErr == nil {
				upgraded = true
				return nil
			}
		}
		return opErr
	})
	if err == nil && upgraded {
		m.upgradeSessionEncoding(connectionID, EncodingGB18030, "")
	}
	return err
}

func (m *Manager) upgradeSessionEncoding(connectionID, enc, homeDir string) {
	m.mu.RLock()
	sess := m.sessions[connectionID]
	m.mu.RUnlock()
	if sess == nil {
		return
	}
	sess.mu.Lock()
	prevEnc := sess.config.Encoding
	sess.config.Encoding = enc
	if homeDir != "" {
		sess.homeDir = homeDir
	}
	// If switching away from UTF-8, re-dial cleanly so DialWithDisabledUTF8(true) is applied.
	if prevEnc == EncodingUTF8 && enc != EncodingUTF8 {
		if reconn, usedEnc, err := dialWithAutoLoginEncoding(sess.config, sess.rawLog); err == nil {
			if sess.conn != nil {
				_ = sess.conn.Quit()
			}
			sess.conn = reconn
			sess.config.Encoding = usedEnc
			sess.lastOK = time.Now()
		}
	}
	profile := EndpointProfile{
		Protocol:     sess.config.Protocol,
		Encoding:     sess.config.Encoding,
		DisableMLSD:  sess.config.DisableMLSD,
		DisableEPSV:  sess.config.DisableEPSV,
		IgnorePASVIP: sess.config.IgnorePASVIP,
		ListStrategy: sess.listStrategy,
		HomeDir:      sess.homeDir,
	}
	key := sess.config.ProfileKey()
	sess.mu.Unlock()
	m.store.SetProfile(key, profile)
}

func (m *Manager) ReadText(connectionID, remotePath string, maxBytes int64, encodingName ...string) (string, int64, bool, string, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxTextBytes
	}
	reqEnc := "auto"
	if len(encodingName) > 0 && strings.TrimSpace(encodingName[0]) != "" {
		reqEnc = strings.TrimSpace(encodingName[0])
	}
	normalized := NormalizeRemotePath(remotePath)
	var content string
	var total int64
	var truncated bool
	usedEnc := EncodingUTF8

	err := m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		resp, err := conn.Retr(EncodeRemote(normalized, enc))
		if err != nil {
			return err
		}
		defer func() { _ = resp.Close() }()

		data, err := io.ReadAll(io.LimitReader(resp, maxBytes+1))
		if err != nil {
			return err
		}
		if int64(len(data)) > maxBytes {
			truncated = true
			data = data[:maxBytes]
		}
		total = int64(len(data))
		content, usedEnc = DecodeBytes(data, reqEnc)
		return nil
	})
	return content, total, truncated, usedEnc, err
}

func (m *Manager) WriteText(connectionID, remotePath, content string, encodingName ...string) (int64, error) {
	reqEnc := EncodingUTF8
	if len(encodingName) > 0 && strings.TrimSpace(encodingName[0]) != "" && strings.ToLower(strings.TrimSpace(encodingName[0])) != "auto" {
		reqEnc = strings.TrimSpace(encodingName[0])
	}
	data, err := EncodeBytes(content, reqEnc)
	if err != nil {
		return 0, fmt.Errorf("encode text (%s): %w", reqEnc, err)
	}
	normalized := NormalizeRemotePath(remotePath)
	err = m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		return conn.Stor(EncodeRemote(normalized, enc), bytes.NewReader(data))
	})
	if err != nil {
		return 0, err
	}
	return int64(len(data)), nil
}

type progressReader struct {
	ctx       context.Context
	r         io.Reader
	total     int64
	written   int64
	lastPct   int
	lastBytes int64
	onProg    func(written, total int64)
}

func (pr *progressReader) Read(p []byte) (int, error) {
	if pr.ctx != nil {
		if err := pr.ctx.Err(); err != nil {
			return 0, err
		}
	}
	n, err := pr.r.Read(p)
	if n > 0 {
		pr.written += int64(n)
		if pr.onProg != nil {
			if pr.total > 0 {
				pct := int(pr.written * 100 / pr.total)
				if pct >= pr.lastPct+5 || pr.written == pr.total {
					pr.lastPct = pct
					pr.onProg(pr.written, pr.total)
				}
			} else if pr.written-pr.lastBytes >= 256*1024 {
				pr.lastBytes = pr.written
				pr.onProg(pr.written, 0)
			}
		}
	}
	return n, err
}

func resolveLocalConflictPath(targetPath, policy string, srcSize int64, srcMod time.Time) (string, bool) {
	if policy == "" || policy == "overwrite" {
		return targetPath, false
	}
	fi, err := os.Stat(targetPath)
	if err != nil {
		return targetPath, false
	}
	switch policy {
	case "skip":
		return targetPath, true
	case "newer":
		if !srcMod.IsZero() && srcMod.After(fi.ModTime()) {
			return targetPath, false
		}
		return targetPath, true
	case "diff_size":
		if srcSize >= 0 && srcSize != fi.Size() {
			return targetPath, false
		}
		return targetPath, true
	}
	// "rename": append " (1)", " (2)", ...
	dir := filepath.Dir(targetPath)
	base := filepath.Base(targetPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	for i := 1; i < 1000; i++ {
		cand := filepath.Join(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		if _, err := os.Stat(cand); err != nil {
			return cand, false
		}
	}
	return targetPath, false
}

func remoteFileInfo(conn *ftp.ServerConn, remotePath, enc string) (exists bool, size int64, modTime time.Time, err error) {
	size = -1
	if sz, szErr := conn.FileSize(EncodeRemote(remotePath, enc)); szErr == nil && sz >= 0 {
		if mt, mtErr := conn.GetTime(EncodeRemote(remotePath, enc)); mtErr == nil {
			modTime = mt
		}
		return true, sz, modTime, nil
	} else if szErr != nil {
		low := strings.ToLower(szErr.Error())
		if strings.Contains(low, "no such file") || strings.Contains(low, "not found") || strings.Contains(low, "cannot find") {
			return false, -1, time.Time{}, nil
		}
	}
	// Fallback for servers that reject SIZE: check parent directory via NameList.
	idx := strings.LastIndex(remotePath, "/")
	dir := "/"
	base := remotePath
	if idx >= 0 {
		dir = remotePath[:idx]
		if dir == "" {
			dir = "/"
		}
		base = remotePath[idx+1:]
	}
	names, nlErr := conn.NameList(EncodeRemote(dir, enc))
	if nlErr != nil {
		return false, -1, time.Time{}, nlErr
	}
	for _, n := range names {
		decoded := strings.TrimRight(DecodeRemote(n, enc), "/\\")
		if s := strings.LastIndexAny(decoded, "/\\"); s >= 0 {
			decoded = decoded[s+1:]
		}
		if strings.EqualFold(decoded, base) {
			return true, -1, time.Time{}, nil
		}
	}
	return false, -1, time.Time{}, nil
}

func resolveRemoteConflictPath(conn *ftp.ServerConn, remotePath, enc, policy string, srcSize int64, srcMod time.Time) (string, bool, error) {
	if policy == "" || policy == "overwrite" {
		return remotePath, false, nil
	}
	exists, remSize, remMod, err := remoteFileInfo(conn, remotePath, enc)
	if err != nil {
		// Fail closed instead of silently overwriting when existence check fails.
		return remotePath, false, fmt.Errorf("检查远程同名文件失败: %w", err)
	}
	if !exists {
		return remotePath, false, nil
	}
	switch policy {
	case "skip":
		return remotePath, true, nil
	case "newer":
		if !remMod.IsZero() && !srcMod.IsZero() && srcMod.After(remMod) {
			return remotePath, false, nil
		}
		return remotePath, true, nil
	case "diff_size":
		if remSize >= 0 && srcSize >= 0 && srcSize != remSize {
			return remotePath, false, nil
		}
		return remotePath, true, nil
	}
	idx := strings.LastIndex(remotePath, "/")
	dir := "/"
	base := remotePath
	if idx >= 0 {
		dir = remotePath[:idx]
		if dir == "" {
			dir = "/"
		}
		base = remotePath[idx+1:]
	}
	dot := strings.LastIndex(base, ".")
	stem := base
	ext := ""
	if dot > 0 {
		stem = base[:dot]
		ext = base[dot:]
	}
	for i := 1; i < 1000; i++ {
		cand := JoinRemotePath(dir, fmt.Sprintf("%s (%d)%s", stem, i, ext))
		cExists, _, _, cErr := remoteFileInfo(conn, cand, enc)
		if cErr != nil {
			return remotePath, false, fmt.Errorf("检查重命名目标失败: %w", cErr)
		}
		if !cExists {
			return cand, false, nil
		}
	}
	return remotePath, false, nil
}

func (m *Manager) UploadFile(connectionID, localPath, remotePath string) (int64, error) {
	n, _, _, err := m.UploadFileWithOptions(connectionID, localPath, remotePath, "overwrite", "", nil)
	return n, err
}

func (m *Manager) UploadFileWithOptions(
	connectionID, localPath, remotePath, conflict, transferID string,
	onProgress func(written, total int64),
) (int64, string, bool, error) {
	cleanLocal, err := normalizeLocalPathStrict(localPath)
	if err != nil {
		return 0, remotePath, false, err
	}
	f, err := os.Open(cleanLocal)
	if err != nil {
		return 0, remotePath, false, fmt.Errorf("open local file: %w", err)
	}
	defer func() { _ = f.Close() }()

	stat, err := f.Stat()
	if err != nil {
		return 0, remotePath, false, fmt.Errorf("stat local file: %w", err)
	}
	if stat.IsDir() {
		return 0, remotePath, false, fmt.Errorf("local path is a directory: %s", cleanLocal)
	}

	ctx, done := m.registerTransfer(transferID)
	defer done()

	normalized := NormalizeRemotePath(remotePath)
	finalRemote := normalized
	skipped := false
	err = m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		target, shouldSkip, cErr := resolveRemoteConflictPath(conn, normalized, enc, conflict, stat.Size(), stat.ModTime())
		if cErr != nil {
			return cErr
		}
		finalRemote = target
		if shouldSkip {
			skipped = true
			return nil
		}
		_, _ = f.Seek(0, io.SeekStart)
		pr := &progressReader{ctx: ctx, r: f, total: stat.Size(), onProg: onProgress}
		return conn.Stor(EncodeRemote(target, enc), pr)
	})
	if err != nil {
		return 0, finalRemote, false, err
	}
	if skipped {
		return 0, finalRemote, true, nil
	}
	return stat.Size(), finalRemote, false, nil
}

func (m *Manager) DownloadFile(connectionID, remotePath, localPath string) (int64, error) {
	n, _, _, err := m.DownloadFileWithOptions(connectionID, remotePath, localPath, "overwrite", "", nil)
	return n, err
}

func (m *Manager) DownloadFileWithOptions(
	connectionID, remotePath, localPath, conflict, transferID string,
	onProgress func(written, total int64),
) (int64, string, bool, error) {
	cleanLocal, err := normalizeLocalPathStrict(localPath)
	if err != nil {
		return 0, localPath, false, err
	}
	normalized := NormalizeRemotePath(remotePath)

	var remSize int64 = -1
	var remMod time.Time
	if conflict == "newer" || conflict == "diff_size" {
		_ = m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
			_, remSize, remMod, _ = remoteFileInfo(conn, normalized, enc)
			return nil
		})
	}

	finalLocal, shouldSkip := resolveLocalConflictPath(cleanLocal, conflict, remSize, remMod)
	if shouldSkip {
		return 0, finalLocal, true, nil
	}
	if err := os.MkdirAll(filepath.Dir(finalLocal), 0o755); err != nil {
		return 0, finalLocal, false, fmt.Errorf("create local directory: %w", err)
	}

	out, err := os.CreateTemp(filepath.Dir(finalLocal), ".dbxftp-*.part")
	if err != nil {
		return 0, finalLocal, false, fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := out.Name()

	ctx, done := m.registerTransfer(transferID)
	defer done()

	var written int64
	err = m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		// Reset temp file on retry so partial bytes are never appended twice.
		_ = out.Truncate(0)
		_, _ = out.Seek(0, io.SeekStart)
		wirePath := EncodeRemote(normalized, enc)
		total, _ := conn.FileSize(wirePath)
		resp, err := conn.Retr(wirePath)
		if err != nil {
			return err
		}
		defer func() { _ = resp.Close() }()

		pr := &progressReader{ctx: ctx, r: resp, total: total, onProg: onProgress}
		n, copyErr := io.Copy(out, pr)
		written = n
		return copyErr
	})
	closeErr := out.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return 0, finalLocal, false, err
	}
	if closeErr != nil {
		_ = os.Remove(tmpPath)
		return 0, finalLocal, false, fmt.Errorf("close temp file: %w", closeErr)
	}
	if err := os.Rename(tmpPath, finalLocal); err != nil {
		// Keep temp file so user doesn't lose a large completed download if target is locked by Excel/WPS.
		return written, tmpPath, false, fmt.Errorf("target file locked or unwritable (saved temp to %s): %w", tmpPath, err)
	}
	return written, finalLocal, false, nil
}

// DirTransferResult summarizes a recursive folder upload or download.
type DirTransferResult struct {
	Succeeded int      `json:"succeeded"`
	Skipped   int      `json:"skipped"`
	Failed    int      `json:"failed"`
	Errors    []string `json:"errors,omitempty"`
}

// UploadDir recursively uploads a local directory tree to remoteDir.
func (m *Manager) UploadDir(connectionID, localDir, remoteDir, conflict, transferID string, onProgress func(file string, written, total int64)) (DirTransferResult, error) {
	cleanRoot, err := normalizeLocalPathStrict(localDir)
	if err != nil {
		return DirTransferResult{}, err
	}
	normRemote := NormalizeRemotePath(remoteDir)
	res := DirTransferResult{}

	_ = m.withSessionAndAutoGBK(connectionID, []string{normRemote}, func(conn *ftp.ServerConn, enc string) error {
		return ensureRemoteDir(conn, normRemote, enc)
	})

	err = filepath.WalkDir(cleanRoot, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			res.Failed++
			res.Errors = append(res.Errors, walkErr.Error())
			return nil
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			return nil
		}
		targetRemote := JoinRemotePath(normRemote, filepath.ToSlash(rel))
		_ = m.withSessionAndAutoGBK(connectionID, []string{path.Dir(targetRemote)}, func(conn *ftp.ServerConn, enc string) error {
			return ensureRemoteDir(conn, path.Dir(targetRemote), enc)
		})
		_, _, skipped, uerr := m.UploadFileWithOptions(connectionID, p, targetRemote, conflict, transferID, func(w, t int64) {
			if onProgress != nil {
				onProgress(targetRemote, w, t)
			}
		})
		if uerr != nil {
			res.Failed++
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", rel, uerr))
			if strings.Contains(uerr.Error(), "context canceled") {
				return uerr
			}
			return nil
		}
		if skipped {
			res.Skipped++
		} else {
			res.Succeeded++
		}
		return nil
	})
	return res, err
}

// DownloadDir recursively downloads a remote directory tree to localDir.
func (m *Manager) DownloadDir(connectionID, remoteDir, localDir, conflict, transferID string, onProgress func(file string, written, total int64)) (DirTransferResult, error) {
	cleanRoot, err := normalizeLocalPathStrict(localDir)
	if err != nil {
		return DirTransferResult{}, err
	}
	normRemote := NormalizeRemotePath(remoteDir)
	res := DirTransferResult{}

	var walk func(rem, loc string) error
	walk = func(rem, loc string) error {
		if err := os.MkdirAll(loc, 0o755); err != nil {
			res.Failed++
			res.Errors = append(res.Errors, err.Error())
			return nil
		}
		lr, err := m.ListDetailed(connectionID, rem)
		if err != nil {
			res.Failed++
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", rem, err))
			return nil
		}
		for _, e := range lr.Entries {
			localTarget := filepath.Join(loc, e.Name)
			if e.Type == "dir" {
				if err := walk(e.Path, localTarget); err != nil {
					return err
				}
				continue
			}
			_, _, skipped, derr := m.DownloadFileWithOptions(connectionID, e.Path, localTarget, conflict, transferID, func(w, t int64) {
				if onProgress != nil {
					onProgress(e.Path, w, t)
				}
			})
			if derr != nil {
				res.Failed++
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", e.Path, derr))
				if strings.Contains(derr.Error(), "context canceled") {
					return derr
				}
				continue
			}
			if skipped {
				res.Skipped++
			} else {
				res.Succeeded++
			}
		}
		return nil
	}
	err = walk(normRemote, cleanRoot)
	return res, err
}

func (m *Manager) UploadBase64(connectionID, remotePath, dataBase64 string) (int64, error) {
	n, _, _, err := m.UploadBase64WithOptions(connectionID, remotePath, dataBase64, "overwrite")
	return n, err
}

func (m *Manager) UploadBase64WithOptions(connectionID, remotePath, dataBase64, conflict string) (int64, string, bool, error) {
	raw, err := base64.StdEncoding.DecodeString(dataBase64)
	if err != nil {
		return 0, remotePath, false, fmt.Errorf("invalid base64 payload: %w", err)
	}
	if int64(len(raw)) > DefaultMaxBase64Bytes {
		return 0, remotePath, false, fmt.Errorf("file exceeds %d bytes inline upload limit; use local path upload instead", DefaultMaxBase64Bytes)
	}
	normalized := NormalizeRemotePath(remotePath)
	finalRemote := normalized
	skipped := false
	err = m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		target, shouldSkip, cErr := resolveRemoteConflictPath(conn, normalized, enc, conflict, int64(len(raw)), time.Now())
		if cErr != nil {
			return cErr
		}
		finalRemote = target
		if shouldSkip {
			skipped = true
			return nil
		}
		return conn.Stor(EncodeRemote(target, enc), bytes.NewReader(raw))
	})
	if err != nil {
		return 0, finalRemote, false, err
	}
	if skipped {
		return 0, finalRemote, true, nil
	}
	return int64(len(raw)), finalRemote, false, nil
}

func (m *Manager) DownloadBase64(connectionID, remotePath string, maxBytes int64) (string, int64, error) {
	if maxBytes <= 0 || maxBytes > DefaultMaxBase64Bytes {
		maxBytes = DefaultMaxBase64Bytes
	}
	normalized := NormalizeRemotePath(remotePath)
	var data []byte
	err := m.withSessionAndAutoGBK(connectionID, []string{normalized}, func(conn *ftp.ServerConn, enc string) error {
		resp, err := conn.Retr(EncodeRemote(normalized, enc))
		if err != nil {
			return err
		}
		defer func() { _ = resp.Close() }()

		buf, err := io.ReadAll(io.LimitReader(resp, maxBytes+1))
		if err != nil {
			return err
		}
		if int64(len(buf)) > maxBytes {
			return fmt.Errorf("file exceeds %d bytes inline download limit; use local path download instead", maxBytes)
		}
		data = buf
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	return base64.StdEncoding.EncodeToString(data), int64(len(data)), nil
}
