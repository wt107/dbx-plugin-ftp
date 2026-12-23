package ftpclient

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// LocalEntry represents a local file or directory item for the dual-pane browser.
type LocalEntry struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Type    string `json:"type"` // "file" | "dir"
	Size    int64  `json:"size"`
	ModTime string `json:"modTime,omitempty"`
}

// LocalListResult holds a local directory listing plus navigation metadata.
type LocalListResult struct {
	Path    string       `json:"path"`
	Parent  string       `json:"parent"`
	Entries []LocalEntry `json:"entries"`
}

// ListLocalDrives returns available root drives (C:\..Z:\ on Windows, / and ~ on Unix).
// On Windows, drives are probed concurrently with a short deadline so offline mapped drives
// never stall plugin startup.
func ListLocalDrives() []string {
	var roots []string
	if runtime.GOOS == "windows" {
		const count = 'Z' - 'C' + 1
		found := make([]bool, count)
		var wg sync.WaitGroup
		for i := 0; i < count; i++ {
			ch := rune('C' + i)
			root := fmt.Sprintf("%c:\\", ch)
			wg.Add(1)
			go func(idx int, r string) {
				defer wg.Done()
				if _, err := os.Stat(r); err == nil {
					found[idx] = true
				}
			}(i, root)
		}
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(1500 * time.Millisecond):
		}
		for i := 0; i < count; i++ {
			if found[i] {
				roots = append(roots, fmt.Sprintf("%c:\\", rune('C'+i)))
			}
		}
		if len(roots) == 0 {
			roots = append(roots, `C:\`)
		}
		return roots
	}
	roots = append(roots, "/")
	if home, err := os.UserHomeDir(); err == nil && home != "" && home != "/" {
		roots = append(roots, home)
	}
	return roots
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func normalizeLocalPathStrict(p string) (string, error) {
	p = strings.TrimSpace(p)
	if len(p) >= 2 && p[1] == ':' && isASCIIAlpha(p[0]) {
		// Bare "D:" -> "D:\"; reject drive-relative "D:foo".
		if len(p) == 2 {
			return strings.ToUpper(p) + `\`, nil
		}
		if p[2] != '\\' && p[2] != '/' {
			return "", fmt.Errorf("不支持盘符相对路径 '%s'，请使用完整路径如 %s\\", p, strings.ToUpper(p[:2]))
		}
	}
	return filepath.Clean(p), nil
}

func normalizeLocalPath(p string) string {
	clean, err := normalizeLocalPathStrict(p)
	if err != nil {
		return filepath.Clean(strings.TrimSpace(p))
	}
	return clean
}

// DefaultLocalDir returns the user's home directory, falling back to the first root drive.
func DefaultLocalDir() string {
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		if info, err := os.Stat(home); err == nil && info.IsDir() {
			return filepath.Clean(home)
		}
	}
	drives := ListLocalDrives()
	if len(drives) > 0 {
		return drives[0]
	}
	return "."
}

// ListLocalDir lists entries in a local directory (directories first, case-insensitive sort).
func ListLocalDir(dirPath string) (LocalListResult, error) {
	if strings.TrimSpace(dirPath) == "" {
		dirPath = DefaultLocalDir()
	}
	clean, err := normalizeLocalPathStrict(dirPath)
	if err != nil {
		return LocalListResult{}, err
	}
	info, err := os.Stat(clean)
	if err != nil {
		return LocalListResult{}, fmt.Errorf("cannot access local directory '%s': %w", clean, err)
	}
	if !info.IsDir() {
		return LocalListResult{}, fmt.Errorf("local path is not a directory: %s", clean)
	}

	dirEntries, err := os.ReadDir(clean)
	if err != nil {
		return LocalListResult{}, fmt.Errorf("cannot read local directory '%s': %w", clean, err)
	}

	items := make([]LocalEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		full := filepath.Join(clean, name)
		fi, err := de.Info()
		kind := "file"
		var sz int64
		mod := ""
		if de.IsDir() {
			kind = "dir"
		}
		if err == nil {
			if fi.IsDir() {
				kind = "dir"
			}
			sz = fi.Size()
			if !fi.ModTime().IsZero() {
				mod = fi.ModTime().Format(time.RFC3339)
			}
		}
		items = append(items, LocalEntry{
			Name:    name,
			Path:    full,
			Type:    kind,
			Size:    sz,
			ModTime: mod,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Type == "dir" && items[j].Type != "dir" {
			return true
		}
		if items[i].Type != "dir" && items[j].Type == "dir" {
			return false
		}
		return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
	})

	parent := filepath.Dir(clean)
	return LocalListResult{
		Path:    clean,
		Parent:  parent,
		Entries: items,
	}, nil
}

// MakeLocalDir creates a local directory (including missing parents).
func MakeLocalDir(dirPath string) error {
	clean, err := normalizeLocalPathStrict(dirPath)
	if err != nil {
		return err
	}
	if clean == "" || clean == "." {
		return fmt.Errorf("invalid local directory path")
	}
	return os.MkdirAll(clean, 0o755)
}

// RenameLocal renames a local file or directory.
func RenameLocal(oldPath, newPath string) error {
	from, err := normalizeLocalPathStrict(oldPath)
	if err != nil {
		return err
	}
	to, err := normalizeLocalPathStrict(newPath)
	if err != nil {
		return err
	}
	if from == "" || to == "" || from == "." || to == "." {
		return fmt.Errorf("invalid local path")
	}
	return os.Rename(from, to)
}

// DeleteLocal deletes a local file or directory (recursively when recursive=true).
func DeleteLocal(targetPath string, recursive bool) error {
	clean, err := normalizeLocalPathStrict(targetPath)
	if err != nil {
		return err
	}
	if clean == "" || clean == "." || clean == "/" || (len(clean) == 3 && clean[1] == ':' && clean[2] == '\\') {
		return fmt.Errorf("refusing to delete root directory: %s", clean)
	}
	if recursive {
		return os.RemoveAll(clean)
	}
	return os.Remove(clean)
}
