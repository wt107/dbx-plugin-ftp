package ftpclient

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/jlaffaye/ftp"
)

// DispatchRule maps local files/folders matching a keyword/pattern to a remote directory.
type DispatchRule struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Enabled        bool   `json:"enabled"`
	MatchScope     string `json:"matchScope"` // "path" | "name" | "dir"
	MatchType      string `json:"matchType"`  // "contains" | "prefix" | "glob" | "regex"
	Pattern        string `json:"pattern"`
	RemoteDir      string `json:"remoteDir"`
	PreserveSubdir bool   `json:"preserveSubdir"`
	Conflict       string `json:"conflict,omitempty"` // "" | "inherit" | "overwrite" | "skip" | "rename" | "newer" | "diff_size"
}

// DispatchConfig persists the user's rules and last-used local source folder.
type DispatchConfig struct {
	LocalDir string         `json:"localDir"`
	Archive  bool           `json:"archive"`
	Rules    []DispatchRule `json:"rules"`
}

// DispatchPlanItem describes one scanned local file and its resolved remote target.
type DispatchPlanItem struct {
	LocalPath  string `json:"localPath"`
	RelPath    string `json:"relPath"`
	Size       int64  `json:"size"`
	Matched    bool   `json:"matched"`
	RuleName   string `json:"ruleName,omitempty"`
	RemotePath string `json:"remotePath,omitempty"`
	Conflict   string `json:"conflict,omitempty"`
	Status     string `json:"status,omitempty"` // "pending" | "ok" | "skipped" | "archive_error" | "error"
	Error      string `json:"error,omitempty"`
}

// DispatchSummary summarizes a preview or execution run.
type DispatchSummary struct {
	LocalDir      string             `json:"localDir"`
	Total         int                `json:"total"`
	Matched       int                `json:"matched"`
	Unmatched     int                `json:"unmatched"`
	Succeeded     int                `json:"succeeded"`
	Skipped       int                `json:"skipped"`
	ArchiveFailed int                `json:"archiveFailed"`
	Failed        int                `json:"failed"`
	Items         []DispatchPlanItem `json:"items"`
}

func (s *Store) dispatchConfigPath() string {
	return filepath.Join(s.baseDir, "dispatch-rules.json")
}

func (s *Store) LoadDispatchConfig() DispatchConfig {
	s.mu.Lock()
	defer s.mu.Unlock()
	cfg := DispatchConfig{Rules: []DispatchRule{}}
	if data, err := os.ReadFile(s.dispatchConfigPath()); err == nil {
		_ = json.Unmarshal(data, &cfg)
	}
	if cfg.Rules == nil {
		cfg.Rules = []DispatchRule{}
	}
	return cfg
}

func (s *Store) SaveDispatchConfig(cfg DispatchConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.Rules == nil {
		cfg.Rules = []DispatchRule{}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomicFile(s.dispatchConfigPath(), data, 0o600)
}

type compiledRule struct {
	rule DispatchRule
	re   *regexp.Regexp
}

func compileRules(rules []DispatchRule) ([]compiledRule, error) {
	out := make([]compiledRule, 0, len(rules))
	for _, r := range rules {
		cr := compiledRule{rule: r}
		if r.Enabled && strings.EqualFold(strings.TrimSpace(r.MatchType), "regex") && strings.TrimSpace(r.Pattern) != "" {
			re, err := regexp.Compile(r.Pattern)
			if err != nil {
				return nil, fmt.Errorf("invalid regex '%s': %w", r.Pattern, err)
			}
			cr.re = re
		}
		out = append(out, cr)
	}
	return out, nil
}

func matchCompiledRule(cr compiledRule, relSlash, fileName, relDirSlash string) (bool, error) {
	rule := cr.rule
	if !rule.Enabled || strings.TrimSpace(rule.Pattern) == "" {
		return false, nil
	}
	var target string
	switch strings.ToLower(strings.TrimSpace(rule.MatchScope)) {
	case "name":
		target = fileName
	case "dir":
		target = relDirSlash
	default:
		target = relSlash
	}
	pat := rule.Pattern
	switch strings.ToLower(strings.TrimSpace(rule.MatchType)) {
	case "prefix":
		return strings.HasPrefix(strings.ToLower(target), strings.ToLower(pat)), nil
	case "glob":
		ok, err := path.Match(strings.ToLower(pat), strings.ToLower(target))
		if err != nil {
			return false, fmt.Errorf("invalid glob '%s': %w", pat, err)
		}
		return ok, nil
	case "regex":
		if cr.re != nil {
			return cr.re.MatchString(target), nil
		}
		return false, nil
	default: // "contains"
		return strings.Contains(strings.ToLower(target), strings.ToLower(pat)), nil
	}
}

// BuildDispatchPlan walks localDir and matches files against rules in order (first match wins).
func BuildDispatchPlan(localDir string, rules []DispatchRule) (DispatchSummary, error) {
	cleanRoot := normalizeLocalPath(localDir)
	info, err := os.Stat(cleanRoot)
	if err != nil {
		return DispatchSummary{}, fmt.Errorf("cannot access local folder '%s': %w", cleanRoot, err)
	}
	if !info.IsDir() {
		return DispatchSummary{}, fmt.Errorf("local path is not a directory: %s", cleanRoot)
	}

	compiled, err := compileRules(rules)
	if err != nil {
		return DispatchSummary{}, err
	}

	summary := DispatchSummary{LocalDir: cleanRoot, Items: []DispatchPlanItem{}}
	archiveRoot := filepath.Join(cleanRoot, "_sent")

	err = filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// Skip unreadable subdirectories (e.g. System Volume Information) instead of aborting.
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if strings.EqualFold(filepath.Clean(p), archiveRoot) {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		fileName := d.Name()
		relDirSlash := path.Dir(relSlash)
		if relDirSlash == "." {
			relDirSlash = ""
		}

		fi, err := d.Info()
		var sz int64
		if err == nil {
			sz = fi.Size()
		}

		item := DispatchPlanItem{
			LocalPath: p,
			RelPath:   relSlash,
			Size:      sz,
			Status:    "skipped",
		}
		for _, cr := range compiled {
			ok, merr := matchCompiledRule(cr, relSlash, fileName, relDirSlash)
			if merr != nil {
				return merr
			}
			if ok {
				r := cr.rule
				item.Matched = true
				item.RuleName = r.Name
				if item.RuleName == "" {
					item.RuleName = r.Pattern
				}
				baseRemote := NormalizeRemotePath(r.RemoteDir)
				if r.PreserveSubdir && relDirSlash != "" {
					item.RemotePath = JoinRemotePath(JoinRemotePath(baseRemote, relDirSlash), fileName)
				} else {
					item.RemotePath = JoinRemotePath(baseRemote, fileName)
				}
				c := strings.TrimSpace(r.Conflict)
				if c != "" && c != "inherit" {
					item.Conflict = c
				}
				item.Status = "pending"
				break
			}
		}

		summary.Total++
		if item.Matched {
			summary.Matched++
		} else {
			summary.Unmatched++
		}
		summary.Items = append(summary.Items, item)
		return nil
	})
	if err != nil {
		return DispatchSummary{}, err
	}
	return summary, nil
}

func ensureRemoteDir(conn *ftp.ServerConn, remoteDir, encName string) error {
	norm := NormalizeRemotePath(remoteDir)
	if norm == "/" {
		return nil
	}
	parts := strings.Split(strings.TrimPrefix(norm, "/"), "/")
	cur := ""
	var lastErr error
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur += "/" + part
		if err := conn.MakeDir(EncodeRemote(cur, encName)); err != nil {
			msg := strings.ToLower(err.Error())
			// Ignore benign "already exists" responses across IIS/Serv-U/vsftpd.
			if strings.Contains(msg, "exist") || strings.Contains(msg, "550") || strings.Contains(msg, "521") {
				lastErr = err
				continue
			}
			lastErr = err
		}
	}
	return lastErr
}

// RunDispatch executes a dispatch plan over the active connection, honoring conflict policy
// (global or per-rule override) and optional _sent archive.
func (m *Manager) RunDispatch(connectionID, localDir string, rules []DispatchRule, archive bool, conflict ...string) (DispatchSummary, error) {
	defaultPolicy := "overwrite"
	if len(conflict) > 0 && strings.TrimSpace(conflict[0]) != "" {
		defaultPolicy = strings.TrimSpace(conflict[0])
	}
	summary, err := BuildDispatchPlan(localDir, rules)
	if err != nil {
		return summary, err
	}
	cleanRoot := normalizeLocalPath(localDir)

	for i := range summary.Items {
		it := &summary.Items[i]
		if !it.Matched {
			continue
		}
		policy := defaultPolicy
		if it.Conflict != "" && it.Conflict != "inherit" {
			policy = it.Conflict
		}
		start := time.Now()
		f, openErr := os.Open(it.LocalPath)
		if openErr != nil {
			it.Status = "error"
			it.Error = openErr.Error()
			summary.Failed++
			m.store.AppendLog(LogEntry{Action: "dispatch", Target: it.RemotePath, Status: "error", Duration: time.Since(start).Milliseconds(), Message: it.Error})
			continue
		}
		fi, _ := f.Stat()
		var localSize int64
		var localMod time.Time
		if fi != nil {
			localSize = fi.Size()
			localMod = fi.ModTime()
		}

		skipped := false
		finalRemote := it.RemotePath
		uploadErr := m.withSessionAndAutoGBK(connectionID, []string{it.RemotePath}, func(conn *ftp.ServerConn, enc string) error {
			mkErr := ensureRemoteDir(conn, path.Dir(it.RemotePath), enc)
			target, shouldSkip, cErr := resolveRemoteConflictPath(conn, it.RemotePath, enc, policy, localSize, localMod)
			if cErr != nil {
				return cErr
			}
			finalRemote = target
			if shouldSkip {
				skipped = true
				return nil
			}
			_, _ = f.Seek(0, 0)
			if err := conn.Stor(EncodeRemote(target, enc), f); err != nil {
				if mkErr != nil {
					return fmt.Errorf("%w (建目录提示: %v)", err, mkErr)
				}
				return err
			}
			return nil
		})
		_ = f.Close()
		it.RemotePath = finalRemote

		if uploadErr != nil {
			it.Status = "error"
			it.Error = uploadErr.Error()
			summary.Failed++
			m.store.AppendLog(LogEntry{Action: "dispatch", Target: it.RemotePath, Status: "error", Duration: time.Since(start).Milliseconds(), Message: it.Error})
			continue
		}
		if skipped {
			it.Status = "skipped"
			summary.Skipped++
			m.store.AppendLog(LogEntry{Action: "dispatch", Target: it.RemotePath, Status: "skipped", Duration: time.Since(start).Milliseconds(), Message: "conflict=" + policy})
			continue
		}

		it.Status = "ok"
		summary.Succeeded++
		m.store.AppendLog(LogEntry{Action: "dispatch", Target: it.RemotePath, Status: "ok", Size: it.Size, Duration: time.Since(start).Milliseconds(), Message: "rule=" + it.RuleName})

		if archive {
			dst := filepath.Join(cleanRoot, "_sent", filepath.FromSlash(it.RelPath))
			if mkErr := os.MkdirAll(filepath.Dir(dst), 0o755); mkErr != nil {
				it.Status = "archive_error"
				it.Error = "已上传，但创建归档目录失败: " + mkErr.Error()
				summary.ArchiveFailed++
				m.store.AppendLog(LogEntry{Action: "archive", Target: dst, Status: "error", Message: mkErr.Error()})
			} else if rnErr := os.Rename(it.LocalPath, dst); rnErr != nil {
				it.Status = "archive_error"
				it.Error = "已上传，但移动归档失败: " + rnErr.Error()
				summary.ArchiveFailed++
				m.store.AppendLog(LogEntry{Action: "archive", Target: dst, Status: "error", Message: rnErr.Error()})
			}
		}
	}
	return summary, nil
}
