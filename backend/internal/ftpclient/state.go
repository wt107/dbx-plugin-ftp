package ftpclient

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	dbxpluginsdk "github.com/wt107/dbx-plugin-ftp/internal/dbxpluginsdk"
)

const maxLogEntries = 500

// Bookmark represents a saved local or remote directory favorite.
type Bookmark struct {
	Label string `json:"label"`
	Path  string `json:"path"`
	Side  string `json:"side"` // "remote" | "local"
}

// EndpointProfile stores the auto-detected compatibility profile for a host:port endpoint
// so subsequent connections reuse the working protocol and listing/PASV flags immediately.
type EndpointProfile struct {
	Protocol     string `json:"protocol"`
	Encoding     string `json:"encoding,omitempty"`
	DisableMLSD  bool   `json:"disableMlsd"`
	DisableEPSV  bool   `json:"disableEpsv"`
	IgnorePASVIP bool   `json:"ignorePasvIp"`
	ListStrategy string `json:"listStrategy,omitempty"`
	HomeDir      string `json:"homeDir,omitempty"`
	DetectedAt   string `json:"detectedAt,omitempty"`
}

// LogEntry represents a single sanitized operation or transfer log entry.
type LogEntry struct {
	Time     string `json:"time"`
	Action   string `json:"action"`
	Target   string `json:"target"`
	Status   string `json:"status"` // "ok" | "error"
	Size     int64  `json:"size,omitempty"`
	Duration int64  `json:"durationMs,omitempty"`
	Message  string `json:"message,omitempty"`
}

// Store persists detected endpoint profiles, bookmarks, and sanitized operation logs locally.
type Store struct {
	mu            sync.Mutex
	baseDir       string
	cachePath     string
	logPath       string
	legacyLogPath string
	bookmarkPath  string
	profiles      map[string]EndpointProfile
	bookmarks     map[string][]Bookmark
	logs          []LogEntry
	logWrites     int
}

func writeAtomicFile(target string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".dbxftp-tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(tmp, perm)
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func NewStore(baseDir string) *Store {
	if strings.TrimSpace(baseDir) == "" {
		// Prefer DBX official plugin data dir (DBX_PLUGIN_DATA_DIR).
		if sdkDir, err := dbxpluginsdk.EnsureDataDir(); err == nil && strings.TrimSpace(sdkDir) != "" {
			baseDir = sdkDir
		} else if cfgDir, err := os.UserConfigDir(); err == nil {
			baseDir = filepath.Join(cfgDir, "dbx-plugin-ftp")
		} else {
			baseDir = filepath.Join(os.TempDir(), "dbx-plugin-ftp")
		}
	}
	_ = os.MkdirAll(baseDir, 0o700)
	s := &Store{
		baseDir:       baseDir,
		cachePath:     filepath.Join(baseDir, "protocol-cache.json"),
		logPath:       filepath.Join(baseDir, "operation-logs.jsonl"),
		legacyLogPath: filepath.Join(baseDir, "operation-logs.json"),
		bookmarkPath:  filepath.Join(baseDir, "bookmarks.json"),
		profiles:      make(map[string]EndpointProfile),
		bookmarks:     make(map[string][]Bookmark),
		logs:          make([]LogEntry, 0, 64),
	}
	s.load()
	return s
}

func (s *Store) load() {
	if data, err := os.ReadFile(s.cachePath); err == nil {
		var pm map[string]EndpointProfile
		if json.Unmarshal(data, &pm) == nil && pm != nil {
			s.profiles = pm
		} else {
			var legacy map[string]string
			if json.Unmarshal(data, &legacy) == nil && legacy != nil {
				for k, v := range legacy {
					if v != "" {
						s.profiles[k] = EndpointProfile{
							Protocol:    v,
							DisableMLSD: true,
							DisableEPSV: true,
						}
					}
				}
			}
		}
	}
	if data, err := os.ReadFile(s.bookmarkPath); err == nil {
		var bm map[string][]Bookmark
		if json.Unmarshal(data, &bm) == nil && bm != nil {
			s.bookmarks = bm
		}
	}
	// Load append-only JSONL logs first; migrate legacy JSON array if present.
	if f, err := os.Open(s.logPath); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			var e LogEntry
			if json.Unmarshal(sc.Bytes(), &e) == nil && e.Action != "" {
				s.logs = append(s.logs, e)
			}
		}
		_ = f.Close()
		if len(s.logs) > maxLogEntries {
			s.logs = s.logs[len(s.logs)-maxLogEntries:]
		}
		return
	}
	if data, err := os.ReadFile(s.legacyLogPath); err == nil {
		var logs []LogEntry
		if json.Unmarshal(data, &logs) == nil && logs != nil {
			if len(logs) > maxLogEntries {
				logs = logs[len(logs)-maxLogEntries:]
			}
			s.logs = logs
			s.compactLogsLocked()
		}
	}
}

func (s *Store) saveCacheLocked() {
	data, err := json.MarshalIndent(s.profiles, "", "  ")
	if err != nil {
		return
	}
	_ = writeAtomicFile(s.cachePath, data, 0o600)
}

func (s *Store) saveBookmarksLocked() {
	data, err := json.MarshalIndent(s.bookmarks, "", "  ")
	if err != nil {
		return
	}
	_ = writeAtomicFile(s.bookmarkPath, data, 0o600)
}

func (s *Store) compactLogsLocked() {
	var buf strings.Builder
	for _, e := range s.logs {
		if b, err := json.Marshal(e); err == nil {
			buf.Write(b)
			buf.WriteByte('\n')
		}
	}
	_ = writeAtomicFile(s.logPath, []byte(buf.String()), 0o600)
	s.logWrites = 0
}

func (s *Store) GetProfile(endpoint string) (EndpointProfile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p, ok := s.profiles[endpoint]; ok && p.Protocol != "" {
		return p, true
	}
	// Backwards-compatible fallback to legacy host:port key when querying host:port::user.
	if idx := strings.Index(endpoint, "::"); idx > 0 {
		if p, ok := s.profiles[endpoint[:idx]]; ok && p.Protocol != "" {
			return p, true
		}
	}
	return EndpointProfile{}, false
}

func (s *Store) SetProfile(endpoint string, profile EndpointProfile) {
	if profile.DetectedAt == "" {
		profile.DetectedAt = time.Now().Format(time.RFC3339)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.profiles[endpoint] = profile
	s.saveCacheLocked()
}

func (s *Store) GetProtocol(endpoint string) (string, bool) {
	p, ok := s.GetProfile(endpoint)
	return p.Protocol, ok
}

func (s *Store) SetProtocol(endpoint, protocol string) {
	s.SetProfile(endpoint, EndpointProfile{
		Protocol:    protocol,
		DisableMLSD: true,
		DisableEPSV: true,
	})
}

func (s *Store) DeleteProtocol(endpoint string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.profiles, endpoint)
	if idx := strings.Index(endpoint, "::"); idx > 0 {
		delete(s.profiles, endpoint[:idx])
	}
	s.saveCacheLocked()
}

func (s *Store) GetBookmarks(key string) []Bookmark {
	s.mu.Lock()
	defer s.mu.Unlock()
	src := s.bookmarks[key]
	out := make([]Bookmark, len(src))
	copy(out, src)
	return out
}

func (s *Store) SetBookmarks(key string, items []Bookmark) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if items == nil {
		items = []Bookmark{}
	}
	out := make([]Bookmark, len(items))
	copy(out, items)
	s.bookmarks[key] = out
	s.saveBookmarksLocked()
}

func (s *Store) AppendLog(entry LogEntry) {
	if entry.Time == "" {
		entry.Time = time.Now().Format(time.RFC3339)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = append(s.logs, entry)
	if len(s.logs) > maxLogEntries {
		s.logs = s.logs[len(s.logs)-maxLogEntries:]
	}
	s.logWrites++
	if s.logWrites >= 100 {
		s.compactLogsLocked()
		return
	}
	if b, err := json.Marshal(entry); err == nil {
		if f, err := os.OpenFile(s.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
			_, _ = f.Write(append(b, '\n'))
			_ = f.Close()
		}
	}
}

func (s *Store) ListLogs(limit int) []LogEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > len(s.logs) {
		limit = len(s.logs)
	}
	start := len(s.logs) - limit
	out := make([]LogEntry, 0, limit)
	// Return newest first for UI readability.
	for i := len(s.logs) - 1; i >= start; i-- {
		out = append(out, s.logs[i])
	}
	return out
}

func (s *Store) ClearLogs() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logs = s.logs[:0]
	s.compactLogsLocked()
}
