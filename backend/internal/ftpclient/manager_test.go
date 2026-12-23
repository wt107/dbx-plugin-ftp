package ftpclient

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseConfigAndHelpers(t *testing.T) {
	cfg, err := ParseConfig(map[string]any{
		"id":       "conn-1",
		"name":     "Intranet",
		"host":     "192.168.10.20",
		"port":     float64(0),
		"username": "admin",
		"connection_secrets": map[string]any{"password": "s3cr3t"},
		"external_config": map[string]any{
			"protocol":             "ftps-implicit",
			"encoding":             "gbk",
			"ignore_pasv_ip":       true,
			"disable_epsv":         true,
			"tls_skip_verify":      true,
			"tls_min_version":      "1.1",
			"connect_timeout_secs": float64(35),
			"remote_dir":           `\data\..\reports\`,
		},
	})
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if cfg.TimeoutSec != 35 {
		t.Fatalf("expected connect_timeout_secs=35, got %d", cfg.TimeoutSec)
	}
	if cfg.Port != 990 {
		t.Fatalf("expected implicit ftps default port 990, got %d", cfg.Port)
	}
	if cfg.Password != "s3cr3t" {
		t.Fatalf("expected secret password to be resolved")
	}
	if cfg.RemoteDir != "/reports" {
		t.Fatalf("unexpected normalized remote dir: %q", cfg.RemoteDir)
	}
	if info := cfg.SanitizedInfo(); info["password"] != nil {
		t.Fatalf("SanitizedInfo must never include password")
	}

	// GBK roundtrip
	orig := "中文文件_2026.csv"
	enc := EncodeRemote(orig, EncodingGBK)
	if enc == orig {
		t.Fatalf("expected GBK encoded bytes to differ from UTF-8")
	}
	if got := DecodeRemote(enc, EncodingGBK); got != orig {
		t.Fatalf("GBK roundtrip mismatch: got %q want %q", got, orig)
	}

	// Path safety
	if got := NormalizeRemotePath("/a/b/../../.."); got != "/" {
		t.Fatalf("expected root clamp, got %q", got)
	}

	// IPv6 host bracket formatting
	ipv6 := Config{Host: "::1", Port: 2121}
	if got := ipv6.Address(); got != "[::1]:2121" {
		t.Fatalf("expected bracketed IPv6 address, got %q", got)
	}
}

func TestServerRejectsMLSDAndEPSVWith500(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	srv.advertiseMLSD = true
	srv.rejectMLSDWith500 = true
	defer srv.close()

	if err := os.MkdirAll(filepath.Join(srv.root, "inbox"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srv.root, "hello.txt"), []byte("ok"), 0o644); err != nil {
		t.Fatal(err)
	}

	// ParseConfig must default DisableMLSD=true and DisableEPSV=true so we never send MLSD/EPSV.
	cfg, err := ParseConfig(map[string]any{
		"id":       "no-500",
		"host":     "127.0.0.1",
		"port":     float64(srv.port),
		"username": "u",
		"password": "p",
	})
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if !cfg.DisableMLSD || !cfg.DisableEPSV {
		t.Fatalf("expected DisableMLSD=true and DisableEPSV=true by default, got %+v", cfg)
	}

	mgr := NewManagerWithStore(NewStore(t.TempDir()))
	if _, err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	res, err := mgr.ListDetailed(cfg.ID, "/")
	if err != nil {
		t.Fatalf("ListDetailed failed (must not hit 500): %v", err)
	}
	if len(res.Entries) != 2 || res.Entries[0].Name != "inbox" || res.Entries[0].Type != "dir" || res.Entries[1].Name != "hello.txt" {
		t.Fatalf("unexpected entries: %#v (strategy=%s)", res.Entries, res.Strategy)
	}
}

func TestRestrictedRootRejectsSlashWith550(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	srv.rejectSlashWith550 = true
	defer srv.close()

	if err := os.MkdirAll(filepath.Join(srv.root, "upload"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srv.root, "readme.txt"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := NewManagerWithStore(NewStore(t.TempDir()))
	cfg, _ := ParseConfig(map[string]any{
		"id":       "restricted-550",
		"host":     "127.0.0.1",
		"port":     float64(srv.port),
		"username": "u",
		"password": "p",
	})
	if _, err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	res, err := mgr.ListDetailed(cfg.ID, "/")
	if err != nil {
		t.Fatalf("ListDetailed(/) failed despite bare LIST working: %v", err)
	}
	if len(res.Entries) != 2 {
		t.Fatalf("expected 2 entries, got %#v (trace=%v)", res.Entries, res.Trace)
	}
	if res.Strategy != "list-cwd" {
		t.Fatalf("expected strategy=list-cwd, got %q (trace=%v)", res.Strategy, res.Trace)
	}
}

func TestGBKHomeDirAndAutoEncodingDetect(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	// Exact reproduction of the real Windows server trace:
	// PWD returns GBK bytes "/d:/中文目录", explicit CWD/LIST on that path returns 550,
	// only bare LIST works and returns GBK filenames.
	srv.customPWDWire = EncodeRemote("/d:/中文目录", EncodingGBK)
	srv.rejectExplicitPathWith550 = true
	srv.gbkFilenames = true
	defer srv.close()

	srv.customGBKEntries = []string{"测试表格.xlsx"}

	storeDir := t.TempDir()
	mgr := NewManagerWithStore(NewStore(storeDir))
	cfg, _ := ParseConfig(map[string]any{
		"id":       "gbk-win",
		"host":     "127.0.0.1",
		"port":     float64(srv.port),
		"username": "u",
		"password": "p",
		// Default UTF-8 encoding — plugin MUST auto-detect GB18030!
	})
	connRes, err := mgr.Connect(cfg)
	if err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	info := connRes["info"].(map[string]any)
	if info["encoding"] != EncodingGB18030 {
		t.Fatalf("expected auto-detected encoding=gb18030, got %v", info["encoding"])
	}
	if info["homeDir"] != "/d:/中文目录" {
		t.Fatalf("expected decoded homeDir='/d:/中文目录', got %q", info["homeDir"])
	}

	res, err := mgr.ListDetailed(cfg.ID, "/")
	if err != nil {
		t.Fatalf("ListDetailed(/) failed: %v", err)
	}
	if res.ServerPWD != "/d:/中文目录" {
		t.Fatalf("expected ServerPWD='/d:/中文目录', got %q", res.ServerPWD)
	}
	if len(res.Entries) != 1 || res.Entries[0].Name != "测试表格.xlsx" {
		t.Fatalf("expected decoded entry '测试表格.xlsx', got %#v (trace=%v)", res.Entries, res.Trace)
	}
	if res.Strategy != "list-cwd" {
		t.Fatalf("expected strategy=list-cwd, got %q", res.Strategy)
	}
}

func TestASCIIPWDSwitchesToGB18030FromListEntries(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	// Exact reproduction of PWD="/d:" (ASCII) + GBK child folder "测试部门".
	srv.customPWDWire = "/d:"
	srv.gbkFilenames = true
	srv.customGBKEntries = []string{"测试部门"}
	defer srv.close()

	storeDir := t.TempDir()
	mgr := NewManagerWithStore(NewStore(storeDir))
	cfg, _ := ParseConfig(map[string]any{
		"id":       "ascii-pwd-gbk",
		"host":     "127.0.0.1",
		"port":     float64(srv.port),
		"username": "u",
		"password": "p",
	})
	if _, err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	// Listing root must auto-upgrade session encoding & persist it in EndpointProfile.
	res, err := mgr.ListDetailed(cfg.ID, "/")
	if err != nil {
		t.Fatalf("ListDetailed(/) failed: %v", err)
	}
	if len(res.Entries) != 1 || res.Entries[0].Name != "测试部门" {
		t.Fatalf("expected '测试部门', got %#v", res.Entries)
	}
	prof, ok := NewStore(storeDir).GetProfile(cfg.ProfileKey())
	if !ok || prof.Encoding != EncodingGB18030 {
		t.Fatalf("expected persisted profile encoding=gb18030, got %+v (ok=%v)", prof, ok)
	}
}

func TestChineseUsernameGBKLogin(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	srv.requireUserWire = EncodeRemote("测试用户", EncodingGBK)
	srv.requirePassWire = EncodeRemote("密码123", EncodingGBK)
	defer srv.close()

	storeDir := t.TempDir()
	mgr := NewManagerWithStore(NewStore(storeDir))
	cfg, _ := ParseConfig(map[string]any{
		"id":       "zh-login",
		"host":     "127.0.0.1",
		"port":     float64(srv.port),
		"username": "测试用户",
		"password": "密码123",
	})
	res, err := mgr.Connect(cfg)
	if err != nil {
		t.Fatalf("Chinese GBK login failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	info := res["info"].(map[string]any)
	if info["encoding"] != EncodingGB18030 {
		t.Fatalf("expected auto-detected encoding=gb18030 after Chinese login, got %v", info["encoding"])
	}
	prof, ok := NewStore(storeDir).GetProfile(cfg.ProfileKey())
	if !ok || prof.Encoding != EncodingGB18030 {
		t.Fatalf("expected persisted gb18030 profile, got %+v (ok=%v)", prof, ok)
	}
}

func TestEmptyMLSDFallsBackToNLSTWithDirDetection(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	srv.advertiseMLSD = true
	srv.emptyMLSD = true
	defer srv.close()

	if err := os.MkdirAll(filepath.Join(srv.root, "reports"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srv.root, "data.csv"), []byte("a,b\n1,2\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr := NewManager()
	cfg := Config{
		ID:           "mlsd-fallback",
		Name:         "IIS-like",
		Protocol:     ProtocolFTP,
		Host:         "127.0.0.1",
		Port:         srv.port,
		Username:     "u",
		Password:     "p",
		Encoding:     EncodingUTF8,
		IgnorePASVIP: true,
		DisableEPSV:  true,
		TimeoutSec:   10,
	}
	if _, err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	res, err := mgr.ListDetailed(cfg.ID, "/")
	if err != nil {
		t.Fatalf("ListDetailed failed: %v", err)
	}
	if len(res.Entries) != 2 {
		t.Fatalf("expected 2 entries via fallback, got %#v (strategy=%s)", res.Entries, res.Strategy)
	}
	if res.Entries[0].Name != "reports" || res.Entries[0].Type != "dir" {
		t.Fatalf("expected reports to be detected as dir, got %#v", res.Entries[0])
	}
	if res.Entries[1].Name != "data.csv" || res.Entries[1].Type != "file" {
		t.Fatalf("expected data.csv to be detected as file, got %#v", res.Entries[1])
	}
	if res.Strategy != "nlst" {
		t.Fatalf("expected strategy=nlst, got %q", res.Strategy)
	}

	// Verify genuinely empty subdir reports empty-after-fallbacks and does NOT leak root entries.
	if err := os.MkdirAll(filepath.Join(srv.root, "empty_sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	emptyRes, err := mgr.ListDetailed(cfg.ID, "/empty_sub")
	if err != nil {
		t.Fatalf("ListDetailed(/empty_sub) failed: %v", err)
	}
	if len(emptyRes.Entries) != 0 {
		t.Fatalf("expected empty subdir to return 0 entries, got %#v", emptyRes.Entries)
	}
	if emptyRes.Strategy != "empty-after-fallbacks" {
		t.Fatalf("expected empty-after-fallbacks strategy, got %q", emptyRes.Strategy)
	}
}

func TestAutoProtocolDetectCacheAndLogs(t *testing.T) {
	storeDir := t.TempDir()
	tlsCfg := mustSelfSignedTLS(t)

	// 1. Explicit FTPS server with auto detect -> detects ftps-explicit, then caches it.
	ftpsSrv := startMiniFTPServer(t, tlsCfg, false, true)
	defer ftpsSrv.close()

	mgr := NewManagerWithStore(NewStore(storeDir))
	cfg := Config{
		ID:            "auto-ftps",
		Name:          "Auto FTPS",
		Protocol:      ProtocolAuto,
		Host:          "127.0.0.1",
		Port:          ftpsSrv.port,
		Username:      "u",
		Password:      "secret123",
		Encoding:      EncodingUTF8,
		IgnorePASVIP:  true,
		DisableEPSV:   true,
		TLSSkipVerify: true,
		TLSMinVersion: "1.2",
		TimeoutSec:    10,
	}

	res1, err := mgr.Connect(cfg)
	if err != nil {
		t.Fatalf("first auto connect failed: %v", err)
	}
	info1 := res1["info"].(map[string]any)
	if info1["detectedProtocol"] != ProtocolFTPSExplicit || info1["fromCache"] != false {
		t.Fatalf("expected fresh ftps-explicit detection, got %#v", info1)
	}
	_ = mgr.Disconnect(cfg.ID)

	// Second connect must hit cache.
	res2, err := mgr.Connect(cfg)
	if err != nil {
		t.Fatalf("second auto connect failed: %v", err)
	}
	info2 := res2["info"].(map[string]any)
	if info2["detectedProtocol"] != ProtocolFTPSExplicit || info2["fromCache"] != true {
		t.Fatalf("expected cached ftps-explicit hit, got %#v", info2)
	}
	_ = mgr.Disconnect(cfg.ID)

	// Self-signed cert error must NOT silently downgrade to plaintext FTP.
	strictCfg := cfg
	strictCfg.TLSSkipVerify = false
	mgr.Store().DeleteProtocol(strictCfg.Address())
	_, err = mgr.Connect(strictCfg)
	if err == nil || !strings.Contains(err.Error(), "自签名") {
		t.Fatalf("expected self-signed cert refusal message, got: %v", err)
	}

	// 2. Plain FTP server (no AUTH TLS support) -> auto falls back to ftp.
	plainSrv := startMiniFTPServer(t, nil, false, false)
	defer plainSrv.close()
	plainCfg := cfg
	plainCfg.ID = "auto-ftp"
	plainCfg.Port = plainSrv.port
	plainCfg.TLSSkipVerify = false
	resPlain, err := mgr.Connect(plainCfg)
	if err != nil {
		t.Fatalf("auto plain ftp connect failed: %v", err)
	}
	infoPlain := resPlain["info"].(map[string]any)
	if infoPlain["detectedProtocol"] != ProtocolFTP {
		t.Fatalf("expected fallback to plain ftp, got %#v", infoPlain)
	}
	_ = mgr.Disconnect(plainCfg.ID)

	// 3. Reload store from disk and verify protocol cache + logs persisted without password.
	reloaded := NewStore(storeDir)
	if p, ok := reloaded.GetProtocol(plainCfg.ProfileKey()); !ok || p != ProtocolFTP {
		t.Fatalf("expected persisted plain ftp cache, got %q (ok=%v)", p, ok)
	}
	logs := reloaded.ListLogs(20)
	if len(logs) == 0 {
		t.Fatalf("expected persisted operation logs")
	}
	for _, lg := range logs {
		if strings.Contains(lg.Message, "secret123") || strings.Contains(lg.Target, "secret123") {
			t.Fatalf("password leaked into operation log: %#v", lg)
		}
	}
}

func TestDispatchRulesPreviewAndRun(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	defer srv.close()

	storeDir := t.TempDir()
	localRoot := t.TempDir()
	_ = os.MkdirAll(filepath.Join(localRoot, "2026_报表"), 0o755)
	_ = os.MkdirAll(filepath.Join(localRoot, "ops"), 0o755)
	_ = os.WriteFile(filepath.Join(localRoot, "2026_报表", "report.xlsx"), []byte("fin-data"), 0o644)
	_ = os.WriteFile(filepath.Join(localRoot, "ops", "daily_01.csv"), []byte("ops-data"), 0o644)
	_ = os.WriteFile(filepath.Join(localRoot, "misc.tmp"), []byte("skip-me"), 0o644)

	rules := []DispatchRule{
		{ID: "r1", Name: "报表目录", Enabled: true, MatchScope: "dir", MatchType: "contains", Pattern: "报表", RemoteDir: "/reports", PreserveSubdir: false},
		{ID: "r2", Name: "日报CSV", Enabled: true, MatchScope: "name", MatchType: "glob", Pattern: "daily_*.csv", RemoteDir: "/daily", PreserveSubdir: true},
	}

	mgr := NewManagerWithStore(NewStore(storeDir))
	if err := mgr.Store().SaveDispatchConfig(DispatchConfig{LocalDir: localRoot, Archive: true, Rules: rules}); err != nil {
		t.Fatalf("SaveDispatchConfig failed: %v", err)
	}
	reloadedCfg := NewStore(storeDir).LoadDispatchConfig()
	if len(reloadedCfg.Rules) != 2 || !reloadedCfg.Archive {
		t.Fatalf("unexpected reloaded dispatch config: %#v", reloadedCfg)
	}

	preview, err := BuildDispatchPlan(localRoot, rules)
	if err != nil {
		t.Fatalf("BuildDispatchPlan failed: %v", err)
	}
	if preview.Total != 3 || preview.Matched != 2 || preview.Unmatched != 1 {
		t.Fatalf("unexpected preview counts: %#v", preview)
	}

	cfg := Config{ID: "disp", Name: "disp", Protocol: ProtocolFTP, Host: "127.0.0.1", Port: srv.port, Username: "u", Password: "p", Encoding: EncodingUTF8, IgnorePASVIP: true, DisableEPSV: true, TimeoutSec: 10}
	if _, err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	runRes, err := mgr.RunDispatch(cfg.ID, localRoot, rules, true)
	if err != nil {
		t.Fatalf("RunDispatch failed: %v", err)
	}
	if runRes.Succeeded != 2 || runRes.Failed != 0 {
		t.Fatalf("unexpected run summary: %#v", runRes)
	}

	// Verify files arrived in their rule-mapped remote directories.
	if _, err := os.Stat(filepath.Join(srv.root, "reports", "report.xlsx")); err != nil {
		t.Fatalf("expected /reports/report.xlsx on server: %v", err)
	}
	if _, err := os.Stat(filepath.Join(srv.root, "daily", "ops", "daily_01.csv")); err != nil {
		t.Fatalf("expected /daily/ops/daily_01.csv on server: %v", err)
	}
	// Verify local archiving moved matched files to _sent and left unmatched intact.
	if _, err := os.Stat(filepath.Join(localRoot, "_sent", "2026_报表", "report.xlsx")); err != nil {
		t.Fatalf("expected archived report.xlsx: %v", err)
	}
	if _, err := os.Stat(filepath.Join(localRoot, "misc.tmp")); err != nil {
		t.Fatalf("unmatched file should stay untouched: %v", err)
	}
}

func TestLocalFSAndConflictPolicy(t *testing.T) {
	drives := ListLocalDrives()
	if len(drives) == 0 {
		t.Fatalf("expected at least one local drive/root")
	}

	tmp := t.TempDir()
	sub := filepath.Join(tmp, "新建子目录")
	if err := MakeLocalDir(sub); err != nil {
		t.Fatalf("MakeLocalDir failed: %v", err)
	}
	fileA := filepath.Join(tmp, "report.txt")
	if err := os.WriteFile(fileA, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	listed, err := ListLocalDir(tmp)
	if err != nil {
		t.Fatalf("ListLocalDir failed: %v", err)
	}
	if len(listed.Entries) != 2 || listed.Entries[0].Type != "dir" || listed.Entries[1].Name != "report.txt" {
		t.Fatalf("unexpected local listing: %#v", listed.Entries)
	}

	// Conflict policy: skip
	if _, skip := resolveLocalConflictPath(fileA, "skip", -1, time.Time{}); !skip {
		t.Fatalf("expected skip=true for existing file")
	}
	// Conflict policy: rename
	renamed, skip := resolveLocalConflictPath(fileA, "rename", -1, time.Time{})
	if skip || renamed == fileA || !strings.Contains(renamed, "report (1).txt") {
		t.Fatalf("expected renamed path 'report (1).txt', got %q (skip=%v)", renamed, skip)
	}
	// Conflict policy: overwrite
	ow, skip := resolveLocalConflictPath(fileA, "overwrite", -1, time.Time{})
	if skip || ow != fileA {
		t.Fatalf("expected overwrite path unchanged, got %q (skip=%v)", ow, skip)
	}

	// DBX_PLUGIN_DATA_DIR compliance
	customDataDir := t.TempDir()
	t.Setenv("DBX_PLUGIN_DATA_DIR", customDataDir)
	st := NewStore("")
	st.SetProtocol("10.0.0.1:21", ProtocolFTP)
	if _, err := os.Stat(filepath.Join(customDataDir, "protocol-cache.json")); err != nil {
		t.Fatalf("expected store to write inside DBX_PLUGIN_DATA_DIR: %v", err)
	}
}

func TestFTPAndFTPSRoundtrip(t *testing.T) {
	tlsCfg := mustSelfSignedTLS(t)

	cases := []struct {
		name     string
		protocol string
		implicit bool
		explicit bool
	}{
		{name: "plain-ftp", protocol: ProtocolFTP},
		{name: "explicit-ftps", protocol: ProtocolFTPSExplicit, explicit: true},
		{name: "implicit-ftps", protocol: ProtocolFTPSImplicit, implicit: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := startMiniFTPServer(t, tlsCfg, tc.implicit, tc.explicit)
			defer srv.close()

			mgr := NewManager()
			cfg := Config{
				ID:            "test-" + tc.name,
				Name:          tc.name,
				Protocol:      tc.protocol,
				Host:          "127.0.0.1",
				Port:          srv.port,
				Username:      "tester",
				Password:      "pass123",
				RemoteDir:     "/",
				Encoding:      EncodingUTF8,
				IgnorePASVIP:  true,
				DisableEPSV:   true,
				TLSSkipVerify: true,
				TLSMinVersion: "1.2",
				TimeoutSec:    10,
			}

			res, err := mgr.Test(cfg)
			if err != nil {
				t.Fatalf("Test failed: %v", err)
			}
			if res["success"] != true {
				t.Fatalf("expected success=true, got %#v", res)
			}

			if _, err := mgr.Connect(cfg); err != nil {
				t.Fatalf("Connect failed: %v", err)
			}
			defer func() { _ = mgr.Disconnect(cfg.ID) }()

			if err := mgr.Mkdir(cfg.ID, "/docs"); err != nil {
				t.Fatalf("Mkdir failed: %v", err)
			}

			payload := "hello from " + tc.name
			if _, err := mgr.WriteText(cfg.ID, "/docs/note.txt", payload); err != nil {
				t.Fatalf("WriteText failed: %v", err)
			}

			got, size, truncated, usedEnc, err := mgr.ReadText(cfg.ID, "/docs/note.txt", 1024)
			if err != nil {
				t.Fatalf("ReadText failed: %v", err)
			}
			if got != payload || size != int64(len(payload)) || truncated || usedEnc != EncodingUTF8 {
				t.Fatalf("ReadText mismatch: got=%q size=%d truncated=%v enc=%s", got, size, truncated, usedEnc)
			}

			// GBK text content roundtrip with auto-detect on read
			zhText := "内网中文日志测试：成功 2026"
			if _, err := mgr.WriteText(cfg.ID, "/docs/gbk.txt", zhText, EncodingGBK); err != nil {
				t.Fatalf("WriteText(GBK) failed: %v", err)
			}
			decodedZh, _, _, detectedEnc, err := mgr.ReadText(cfg.ID, "/docs/gbk.txt", 1024, "auto")
			if err != nil {
				t.Fatalf("ReadText(auto GBK) failed: %v", err)
			}
			if decodedZh != zhText || detectedEnc != EncodingGB18030 {
				t.Fatalf("GBK auto-detect mismatch: got=%q enc=%s", decodedZh, detectedEnc)
			}

			entries, norm, err := mgr.List(cfg.ID, "/docs")
			if err != nil {
				t.Fatalf("List failed: %v", err)
			}
			if norm != "/docs" || len(entries) != 2 || entries[0].Name != "gbk.txt" || entries[1].Name != "note.txt" {
				t.Fatalf("unexpected entries: norm=%q entries=%#v", norm, entries)
			}

			// Base64 upload / download
			raw := []byte{0x01, 0x02, 0x03, 0x04, 'A', 'B'}
			if _, err := mgr.UploadBase64(cfg.ID, "/docs/bin.dat", base64.StdEncoding.EncodeToString(raw)); err != nil {
				t.Fatalf("UploadBase64 failed: %v", err)
			}
			b64, n, err := mgr.DownloadBase64(cfg.ID, "/docs/bin.dat", 1024)
			if err != nil || n != int64(len(raw)) {
				t.Fatalf("DownloadBase64 failed: n=%d err=%v", n, err)
			}
			decoded, err := base64.StdEncoding.DecodeString(b64)
			if err != nil || string(decoded) != string(raw) {
				t.Fatalf("DownloadBase64 payload mismatch")
			}

			// Rename & Delete
			if err := mgr.Rename(cfg.ID, "/docs/note.txt", "/docs/renamed.txt"); err != nil {
				t.Fatalf("Rename failed: %v", err)
			}

			// Local file upload / download
			tmpDir := t.TempDir()
			srcFile := filepath.Join(tmpDir, "src.txt")
			dstFile := filepath.Join(tmpDir, "nested", "dst.txt")
			if err := os.WriteFile(srcFile, []byte("local-transfer"), 0o644); err != nil {
				t.Fatalf("WriteFile failed: %v", err)
			}
			if _, err := mgr.UploadFile(cfg.ID, srcFile, "/docs/up.txt"); err != nil {
				t.Fatalf("UploadFile failed: %v", err)
			}
			if _, err := mgr.DownloadFile(cfg.ID, "/docs/up.txt", dstFile); err != nil {
				t.Fatalf("DownloadFile failed: %v", err)
			}
			dlBytes, err := os.ReadFile(dstFile)
			if err != nil || string(dlBytes) != "local-transfer" {
				t.Fatalf("downloaded file mismatch: %q err=%v", string(dlBytes), err)
			}

			if err := mgr.Delete(cfg.ID, "/docs/renamed.txt", false, false); err != nil {
				t.Fatalf("Delete file failed: %v", err)
			}
			if err := mgr.Delete(cfg.ID, "/docs", true, true); err != nil {
				t.Fatalf("Delete dir recursive failed: %v", err)
			}
		})
	}
}

func mustSelfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey failed: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate failed: %v", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}
}

// miniFTPServer implements just enough FTP/FTPS (PASV, AUTH TLS, LIST, RETR, STOR, MKD, RNFR/RNTO, DELE, RMD)
// to verify the real wire behavior of ftpclient.Manager in unit tests.
type miniFTPServer struct {
	ln                        net.Listener
	port                      int
	root                      string
	tlsCfg                    *tls.Config
	explicit                  bool
	advertiseMLSD             bool
	emptyMLSD                 bool
	rejectMLSDWith500         bool
	rejectSIZEWith550         bool
	rejectSlashWith550        bool
	rejectExplicitPathWith550 bool
	customPWDWire             string
	gbkFilenames              bool
	customGBKEntries          []string
	requireUserWire           string
	requirePassWire           string
	wg                        sync.WaitGroup
}

func startMiniFTPServer(t *testing.T, tlsCfg *tls.Config, implicit, explicit bool) *miniFTPServer {
	t.Helper()
	var ln net.Listener
	var err error
	if implicit {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	srv := &miniFTPServer{
		ln:       ln,
		port:     ln.Addr().(*net.TCPAddr).Port,
		root:     t.TempDir(),
		tlsCfg:   tlsCfg,
		explicit: explicit,
	}
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go srv.handle(conn, implicit)
		}
	}()
	return srv
}

func (s *miniFTPServer) close() {
	_ = s.ln.Close()
	s.wg.Wait()
}

func (s *miniFTPServer) handle(conn net.Conn, useTLS bool) {
	defer s.wg.Done()
	defer func() { _ = conn.Close() }()

	r := bufio.NewReader(conn)
	write := func(line string) { _, _ = io.WriteString(conn, line+"\r\n") }
	write("220 MiniFTP ready")

	var dataLn net.Listener
	var protTLS bool
	if useTLS {
		protTLS = true
	}
	var renameFrom string
	var lastUser string
	cwd := "/"

	acceptData := func() (net.Conn, error) {
		if dataLn == nil {
			return nil, fmt.Errorf("no PASV listener")
		}
		defer func() {
			_ = dataLn.Close()
			dataLn = nil
		}()
		dc, err := dataLn.Accept()
		if err != nil {
			return nil, err
		}
		if protTLS {
			return tls.Server(dc, s.tlsCfg), nil
		}
		return dc, nil
	}

	resolve := func(arg string) string {
		if !strings.HasPrefix(arg, "/") {
			arg = JoinRemotePath(cwd, arg)
		}
		norm := NormalizeRemotePath(arg)
		return filepath.Join(s.root, filepath.FromSlash(strings.TrimPrefix(norm, "/")))
	}

	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		cmd, arg, _ := strings.Cut(line, " ")
		cmd = strings.ToUpper(cmd)

		switch cmd {
		case "AUTH":
			if strings.ToUpper(arg) == "TLS" && s.explicit {
				write("234 Proceed with TLS negotiation")
				tc := tls.Server(conn, s.tlsCfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				conn = tc
				r = bufio.NewReader(conn)
				useTLS = true
			} else {
				write("502 Unsupported AUTH")
			}
		case "PBSZ":
			write("200 PBSZ=0")
		case "PROT":
			if strings.ToUpper(arg) == "P" {
				protTLS = true
			} else {
				protTLS = false
			}
			write("200 PROT OK")
		case "USER":
			lastUser = arg
			write("331 Password required")
		case "PASS":
			if s.requireUserWire != "" && (lastUser != s.requireUserWire || arg != s.requirePassWire) {
				write("530 Login incorrect")
			} else {
				write("230 Login successful")
			}
		case "FEAT":
			write("211-Features:")
			write(" UTF8")
			write(" AUTH TLS")
			if s.advertiseMLSD {
				write(" MLST type*;size*;modify*;")
				write(" MLSD")
			}
			write("211 End")
		case "EPSV":
			write("500 Unknown command EPSV")
		case "MLSD":
			if s.rejectMLSDWith500 {
				write("500 Unknown command MLSD")
				continue
			}
			write("150 Opening data connection")
			dc, err := acceptData()
			if err != nil {
				write("425 Can't open data connection")
				continue
			}
			if !s.emptyMLSD {
				target := resolve(arg)
				entries, _ := os.ReadDir(target)
				for _, e := range entries {
					typ := "file"
					if e.IsDir() {
						typ = "dir"
					}
					fmt.Fprintf(dc, "type=%s; %s\r\n", typ, e.Name())
				}
			}
			_ = dc.Close()
			write("226 Transfer complete")
		case "NLST":
			write("150 Opening data connection")
			dc, err := acceptData()
			if err != nil {
				write("425 Can't open data connection")
				continue
			}
			target := resolve(arg)
			entries, _ := os.ReadDir(target)
			for _, e := range entries {
				fmt.Fprintf(dc, "%s\r\n", e.Name())
			}
			_ = dc.Close()
			write("226 Transfer complete")
		case "SIZE":
			if s.rejectSIZEWith550 {
				write("550 SIZE not supported")
				continue
			}
			target := resolve(arg)
			info, err := os.Stat(target)
			if err != nil || info.IsDir() {
				write("550 Not a plain file")
			} else {
				write(fmt.Sprintf("213 %d", info.Size()))
			}
		case "OPTS":
			write("200 OK")
		case "TYPE":
			write("200 Type set")
		case "PWD":
			if s.customPWDWire != "" {
				write(fmt.Sprintf("257 \"%s\" is current directory", s.customPWDWire))
			} else {
				write(fmt.Sprintf("257 \"%s\" is current directory", cwd))
			}
		case "CWD":
			if s.rejectExplicitPathWith550 && strings.TrimSpace(arg) != "" {
				write(fmt.Sprintf("550 \"%s: Permission denied.\"", strings.TrimSpace(arg)))
				continue
			}
			target := resolve(arg)
			info, err := os.Stat(target)
			if err != nil || !info.IsDir() {
				write("550 Not a directory")
			} else {
				cwd = NormalizeRemotePath(arg)
				write("250 Directory changed")
			}
		case "NOOP":
			write("200 OK")
		case "PASV":
			if dataLn != nil {
				_ = dataLn.Close()
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				write("425 Can't open data connection")
				continue
			}
			dataLn = ln
			p := ln.Addr().(*net.TCPAddr).Port
			write(fmt.Sprintf("227 Entering Passive Mode (127,0,0,1,%d,%d)", p/256, p%256))
		case "CDUP":
			if cwd != "/" {
				idx := strings.LastIndex(cwd, "/")
				if idx <= 0 {
					cwd = "/"
				} else {
					cwd = cwd[:idx]
				}
			}
			write("250 Directory changed")
		case "LIST":
			listArg := strings.TrimSpace(arg)
			if listArg == "-a" || strings.HasPrefix(listArg, "-a ") {
				write("550 -a: The system cannot find the file specified")
				continue
			}
			if s.rejectSlashWith550 && listArg == "/" {
				write("550 Permission denied on /")
				continue
			}
			if s.rejectExplicitPathWith550 && listArg != "" && listArg != "." {
				write("550 Permission denied.")
				continue
			}
			write("150 Opening data connection")
			dc, err := acceptData()
			if err != nil {
				write("425 Can't open data connection")
				continue
			}
			if s.gbkFilenames && len(s.customGBKEntries) > 0 {
				for _, name := range s.customGBKEntries {
					fmt.Fprintf(dc, "-rw-r--r-- 1 user group 123 Dec 22 17:00 %s\r\n", EncodeRemote(name, EncodingGBK))
				}
				_ = dc.Close()
				write("226 Transfer complete")
				continue
			}
			target := resolve(listArg)
			entries, _ := os.ReadDir(target)
			for _, e := range entries {
				info, err := e.Info()
				if err != nil {
					continue
				}
				mode := "-rw-r--r--"
				if e.IsDir() {
					mode = "drwxr-xr-x"
				}
				fmt.Fprintf(dc, "%s 1 user group %s %s %s\r\n",
					mode,
					strconv.FormatInt(info.Size(), 10),
					info.ModTime().Format("Jan _2 15:04"),
					e.Name(),
				)
			}
			_ = dc.Close()
			write("226 Transfer complete")
		case "MKD":
			if err := os.MkdirAll(resolve(arg), 0o755); err != nil {
				write("550 MKD failed")
			} else {
				write("257 Created")
			}
		case "STOR":
			write("150 Opening data connection")
			dc, err := acceptData()
			if err != nil {
				write("425 Can't open data connection")
				continue
			}
			target := resolve(arg)
			_ = os.MkdirAll(filepath.Dir(target), 0o755)
			f, err := os.Create(target)
			if err == nil {
				_, _ = io.Copy(f, dc)
				_ = f.Close()
			}
			_ = dc.Close()
			write("226 Transfer complete")
		case "RETR":
			target := resolve(arg)
			f, err := os.Open(target)
			if err != nil {
				write("550 File not found")
				continue
			}
			write("150 Opening data connection")
			dc, err := acceptData()
			if err != nil {
				_ = f.Close()
				write("425 Can't open data connection")
				continue
			}
			_, _ = io.Copy(dc, f)
			_ = f.Close()
			_ = dc.Close()
			write("226 Transfer complete")
		case "RNFR":
			renameFrom = resolve(arg)
			write("350 Ready for destination")
		case "RNTO":
			if err := os.Rename(renameFrom, resolve(arg)); err != nil {
				write("550 Rename failed")
			} else {
				write("250 Rename successful")
			}
		case "DELE":
			if err := os.Remove(resolve(arg)); err != nil {
				write("550 Delete failed")
			} else {
				write("250 Deleted")
			}
		case "RMD":
			if err := os.Remove(resolve(arg)); err != nil {
				write("550 Remove dir failed")
			} else {
				write("250 Removed")
			}
		case "QUIT":
			write("221 Goodbye")
			return
		default:
			write("502 Not implemented")
		}
	}
}

func TestNormalizeLocalPathDriveBare(t *testing.T) {
	if got := normalizeLocalPath("D:"); got != `D:\` {
		t.Fatalf("expected D:\\, got %q", got)
	}
	if got := normalizeLocalPath("c:"); got != `C:\` {
		t.Fatalf("expected C:\\, got %q", got)
	}
	if got := normalizeLocalPath("  d:  "); got != `D:\` {
		t.Fatalf("expected D:\\ after trim, got %q", got)
	}
}

func TestRemoteFileExistsFallbackAndDispatchConflict(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	srv.rejectSIZEWith550 = true
	defer srv.close()

	targetDir := filepath.Join(srv.root, "out")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "report.txt"), []byte("old-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	localDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(localDir, "report.txt"), []byte("new-content"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := ParseConfig(map[string]any{
		"id":                 "dispatch-conflict-test",
		"host":               "127.0.0.1",
		"port":               float64(srv.port),
		"username":           "u",
		"connection_secrets": map[string]any{"password": "p"},
		"external_config": map[string]any{
			"protocol": "ftp",
			"encoding": "utf-8",
		},
	})
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	mgr := NewManagerWithStore(NewStore(t.TempDir()))
	if _, err := mgr.Connect(cfg); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	rules := []DispatchRule{{
		ID:        "r1",
		Name:      "reports",
		Enabled:   true,
		MatchScope: "name",
		MatchType: "prefix",
		Pattern:   "report",
		RemoteDir: "/out",
	}}

	// conflict="skip" must rely on NameList fallback when SIZE returns 550 and keep old content.
	sumSkip, err := mgr.RunDispatch("dispatch-conflict-test", localDir, rules, false, "skip")
	if err != nil {
		t.Fatalf("RunDispatch skip failed: %v", err)
	}
	if len(sumSkip.Items) != 1 || sumSkip.Items[0].Status != "skipped" {
		t.Fatalf("expected item skipped, got %+v", sumSkip.Items)
	}
	gotOld, _ := os.ReadFile(filepath.Join(targetDir, "report.txt"))
	if string(gotOld) != "old-content" {
		t.Fatalf("expected original file intact on skip, got %q", string(gotOld))
	}

	// conflict="rename" must upload as report (1).txt when report.txt already exists.
	sumRen, err := mgr.RunDispatch("dispatch-conflict-test", localDir, rules, false, "rename")
	if err != nil {
		t.Fatalf("RunDispatch rename failed: %v", err)
	}
	if sumRen.Succeeded != 1 || sumRen.Items[0].RemotePath != "/out/report (1).txt" {
		t.Fatalf("expected rename to /out/report (1).txt, got %+v", sumRen)
	}
	gotNew, err := os.ReadFile(filepath.Join(targetDir, "report (1).txt"))
	if err != nil || string(gotNew) != "new-content" {
		t.Fatalf("expected renamed file with new-content, got %q err=%v", string(gotNew), err)
	}
}

func TestV100ProfileKeyBOMDriveAndRawLog(t *testing.T) {
	// ProfileKey must isolate users and preserve logical host:port across runtime tunnel override.
	c1 := Config{Host: "127.0.0.1", Port: 2222, LogicalHost: "ftp.internal", LogicalPort: 21, Username: "Alice"}
	c2 := Config{Host: "127.0.0.1", Port: 2222, LogicalHost: "ftp.internal", LogicalPort: 21, Username: "Bob"}
	c3 := Config{Host: "127.0.0.1", Port: 2222, LogicalHost: "other.internal", LogicalPort: 21, Username: "Alice"}
	if c1.ProfileKey() == c2.ProfileKey() || c1.ProfileKey() == c3.ProfileKey() {
		t.Fatalf("expected distinct profile keys, got %q %q %q", c1.ProfileKey(), c2.ProfileKey(), c3.ProfileKey())
	}

	// Legacy host:port fallback in Store.GetProfile.
	st := NewStore(t.TempDir())
	st.SetProtocol("ftp.internal:21", ProtocolFTPSExplicit)
	if p, ok := st.GetProfile(c1.ProfileKey()); !ok || p.Protocol != ProtocolFTPSExplicit {
		t.Fatalf("expected legacy host:port fallback, got %+v ok=%v", p, ok)
	}

	// Bookmarks roundtrip.
	st.SetBookmarks(c1.ProfileKey(), []Bookmark{{Label: "报表", Path: "/reports", Side: "remote"}})
	bms := st.GetBookmarks(c1.ProfileKey())
	if len(bms) != 1 || bms[0].Path != "/reports" {
		t.Fatalf("unexpected bookmarks: %+v", bms)
	}

	// UTF-8 BOM stripped cleanly.
	bomData := append([]byte{0xEF, 0xBB, 0xBF}, []byte("hello,世界")...)
	got, enc := DecodeBytes(bomData, "auto")
	if enc != EncodingUTF8 || got != "hello,世界" {
		t.Fatalf("expected BOM-stripped UTF-8, got %q (%s)", got, enc)
	}

	// Drive-relative X:foo rejected.
	if _, err := normalizeLocalPathStrict("d:foo"); err == nil {
		t.Fatalf("expected error for drive-relative path d:foo")
	}

	// RawLogBuffer masks PASS command.
	rl := newRawLogBuffer()
	rl.add("send", "USER admin\r\n")
	rl.add("send", "PASS supersecret\r\n")
	rl.add("recv", "230 OK\r\n")
	snap := rl.snapshot()
	if len(snap) != 3 || snap[1].Line != "PASS ***" {
		t.Fatalf("expected masked PASS line, got %+v", snap)
	}

	// Short password redacted after PASS.
	if err := sanitizeError(fmt.Errorf("PASS ab failed"), "ab"); strings.Contains(err.Error(), "ab") {
		t.Fatalf("expected short password after PASS to be redacted, got %q", err.Error())
	}
}

func TestV100DirTransferAndInlineConflict(t *testing.T) {
	srv := startMiniFTPServer(t, nil, false, false)
	defer srv.close()

	srcDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "b.txt"), []byte("beta"), 0o644); err != nil {
		t.Fatal(err)
	}

	cfg, err := ParseConfig(map[string]any{
		"id":                 "dir-test",
		"host":               "127.0.0.1",
		"port":               float64(srv.port),
		"username":           "u",
		"connection_secrets": map[string]any{"password": "p"},
		"external_config":    map[string]any{"protocol": "ftp", "encoding": "utf-8"},
	})
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManagerWithStore(NewStore(t.TempDir()))
	if _, err := mgr.Connect(cfg); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Disconnect(cfg.ID) }()

	// Recursive uploadDir.
	upRes, err := mgr.UploadDir(cfg.ID, srcDir, "/uploaded", "overwrite", "tr-up", nil)
	if err != nil || upRes.Succeeded != 2 || upRes.Failed != 0 {
		t.Fatalf("UploadDir unexpected: res=%+v err=%v", upRes, err)
	}

	// Recursive downloadDir.
	dstDir := t.TempDir()
	dlRes, err := mgr.DownloadDir(cfg.ID, "/uploaded", dstDir, "overwrite", "tr-dl", nil)
	if err != nil || dlRes.Succeeded != 2 || dlRes.Failed != 0 {
		t.Fatalf("DownloadDir unexpected: res=%+v err=%v", dlRes, err)
	}
	b, err := os.ReadFile(filepath.Join(dstDir, "sub", "b.txt"))
	if err != nil || string(b) != "beta" {
		t.Fatalf("expected downloaded sub/b.txt=beta, got %q err=%v", string(b), err)
	}

	// UploadBase64WithOptions conflict=skip keeps original content.
	if _, _, skipped, err := mgr.UploadBase64WithOptions(cfg.ID, "/uploaded/a.txt", base64.StdEncoding.EncodeToString([]byte("new")), "skip"); err != nil || !skipped {
		t.Fatalf("expected inline upload skipped, skipped=%v err=%v", skipped, err)
	}
	orig, _ := os.ReadFile(filepath.Join(srv.root, "uploaded", "a.txt"))
	if string(orig) != "alpha" {
		t.Fatalf("expected original content preserved, got %q", string(orig))
	}

	// RawLogs populated by control channel wrapper.
	if len(mgr.RawLogs(cfg.ID)) == 0 {
		t.Fatalf("expected raw FTP control logs to be captured")
	}
}
