package main

import (
	"encoding/json"
	"log"
	"strings"
	"time"

	dbxpluginsdk "github.com/wt107/dbx-plugin-ftp/internal/dbxpluginsdk"
	"github.com/wt107/dbx-plugin-ftp/internal/ftpclient"
)

const (
	pluginID      = "io.github.wt107.ftp"
	pluginVersion = "1.0.0"
)

type ftpPlugin struct {
	manager *ftpclient.Manager
}

func (p *ftpPlugin) Handle(
	_ dbxpluginsdk.RequestContext,
	method string,
	params json.RawMessage,
	emitter *dbxpluginsdk.Emitter,
) (any, *dbxpluginsdk.PluginError) {
	values := map[string]any{}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &values); err != nil {
			return nil, dbxpluginsdk.NewError(-32602, "Invalid request parameters")
		}
	}

	switch method {
	case "connection/test":
		cfg, err := parseConnectionParam(values)
		if err != nil {
			return map[string]any{"success": false, "message": err.Error()}, nil
		}
		res, err := p.manager.Test(cfg)
		if err != nil {
			return map[string]any{"success": false, "message": err.Error()}, nil
		}
		return res, nil

	case "connection/connect":
		cfg, err := parseConnectionParam(values)
		if err != nil {
			return nil, dbxpluginsdk.NewError(-32602, err.Error())
		}
		res, err := p.manager.Connect(cfg)
		if err != nil {
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		return res, nil

	case "connection/disconnect":
		connID, perr := extractConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		_ = p.manager.Disconnect(connID)
		return map[string]any{"success": true}, nil

	case "ftp/ping":
		connID := stringField(values, "connectionId")
		info, connected := p.manager.SessionInfo(connID)
		return map[string]any{
			"ok":           true,
			"plugin":       pluginID,
			"version":      pluginVersion,
			"connectionId": connID,
			"connected":    connected,
			"info":         info,
		}, nil

	case "ftp/list":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		path := stringField(values, "path")
		res, err := p.manager.ListDetailed(connID, path)
		if err != nil {
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		return res, nil

	case "ftp/logs":
		limit := int(int64Field(values, "limit", 200))
		return map[string]any{"logs": p.manager.Store().ListLogs(limit)}, nil

	case "ftp/rawLogs":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		return map[string]any{"lines": p.manager.RawLogs(connID)}, nil

	case "ftp/clearRawLogs":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		p.manager.ClearRawLogs(connID)
		return map[string]any{"success": true}, nil

	case "ftp/bookmarksGet":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		key := connID
		if info, ok := p.manager.SessionInfo(connID); ok {
			if pk, ok := info["profileKey"].(string); ok && pk != "" {
				key = pk
			}
		}
		return map[string]any{"bookmarks": p.manager.Store().GetBookmarks(key)}, nil

	case "ftp/bookmarksSave":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		var req struct {
			Bookmarks []ftpclient.Bookmark `json:"bookmarks"`
		}
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, dbxpluginsdk.NewError(-32602, "Invalid bookmarks: "+err.Error())
		}
		key := connID
		if info, ok := p.manager.SessionInfo(connID); ok {
			if pk, ok := info["profileKey"].(string); ok && pk != "" {
				key = pk
			}
		}
		p.manager.Store().SetBookmarks(key, req.Bookmarks)
		return map[string]any{"success": true}, nil

	case "ftp/cancel":
		transferID := stringField(values, "transferId")
		if transferID == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing transferId")
		}
		ok := p.manager.CancelTransfer(transferID)
		return map[string]any{"success": ok}, nil

	case "ftp/diagnose":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		res, err := p.manager.Diagnose(connID)
		if err != nil {
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		return res, nil

	case "ftp/clearLogs":
		p.manager.Store().ClearLogs()
		return map[string]any{"success": true}, nil

	case "ftp/forgetProtocol":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		if info, ok := p.manager.SessionInfo(connID); ok {
			key := ""
			if pk, ok := info["profileKey"].(string); ok && pk != "" {
				key = pk
			} else if host, ok := info["host"].(string); ok {
				port, _ := info["port"].(int)
				user, _ := info["username"].(string)
				cfg := ftpclient.Config{Host: host, Port: port, LogicalHost: host, LogicalPort: port, Username: user}
				key = cfg.ProfileKey()
			}
			if key != "" {
				p.manager.Store().DeleteProtocol(key)
				return map[string]any{"success": true, "endpoint": key}, nil
			}
		}
		return map[string]any{"success": false, "message": "当前无活动连接会话，请重新连接后再试"}, nil

	case "ftp/dispatchRulesGet":
		return p.manager.Store().LoadDispatchConfig(), nil

	case "ftp/dispatchRulesSave":
		var cfg ftpclient.DispatchConfig
		if err := json.Unmarshal(params, &cfg); err != nil {
			return nil, dbxpluginsdk.NewError(-32602, "Invalid dispatch config: "+err.Error())
		}
		if err := p.manager.Store().SaveDispatchConfig(cfg); err != nil {
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		return map[string]any{"success": true}, nil

	case "ftp/dispatchPreview":
		var req struct {
			LocalDir string                   `json:"localDir"`
			Rules    []ftpclient.DispatchRule `json:"rules"`
		}
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, dbxpluginsdk.NewError(-32602, "Invalid dispatch preview request")
		}
		summary, err := ftpclient.BuildDispatchPlan(req.LocalDir, req.Rules)
		if err != nil {
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		return summary, nil

	case "ftp/dispatchRun":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		var req struct {
			LocalDir string                   `json:"localDir"`
			Rules    []ftpclient.DispatchRule `json:"rules"`
			Archive  bool                     `json:"archive"`
			Conflict string                   `json:"conflict"`
		}
		if err := json.Unmarshal(params, &req); err != nil {
			return nil, dbxpluginsdk.NewError(-32602, "Invalid dispatch run request")
		}
		summary, err := p.manager.RunDispatch(connID, req.LocalDir, req.Rules, req.Archive, req.Conflict)
		if err != nil {
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		return summary, nil

	case "ftp/mkdir":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		path := stringField(values, "path")
		if path == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing path")
		}
		start := time.Now()
		if err := p.manager.Mkdir(connID, path); err != nil {
			p.recordLog("mkdir", path, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("mkdir", path, "ok", 0, start, "")
		return map[string]any{"success": true}, nil

	case "ftp/rename":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		from := stringField(values, "from")
		to := stringField(values, "to")
		if from == "" || to == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing from/to path")
		}
		start := time.Now()
		if err := p.manager.Rename(connID, from, to); err != nil {
			p.recordLog("rename", from+" -> "+to, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("rename", from+" -> "+to, "ok", 0, start, "")
		return map[string]any{"success": true}, nil

	case "ftp/delete":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		path := stringField(values, "path")
		if path == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing path")
		}
		isDir := boolField(values, "isDir", false)
		recursive := boolField(values, "recursive", false)
		start := time.Now()
		if err := p.manager.Delete(connID, path, isDir, recursive); err != nil {
			p.recordLog("delete", path, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("delete", path, "ok", 0, start, "")
		return map[string]any{"success": true}, nil

	case "ftp/readText":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		path := stringField(values, "path")
		if path == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing path")
		}
		maxBytes := int64Field(values, "maxBytes", ftpclient.DefaultMaxTextBytes)
		enc := stringField(values, "encoding")
		start := time.Now()
		content, size, truncated, usedEnc, err := p.manager.ReadText(connID, path, maxBytes, enc)
		if err != nil {
			p.recordLog("readText", path, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("readText", path, "ok", size, start, "enc="+usedEnc)
		return map[string]any{
			"path":      ftpclient.NormalizeRemotePath(path),
			"content":   content,
			"size":      size,
			"truncated": truncated,
			"encoding":  usedEnc,
		}, nil

	case "ftp/writeText":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		path := stringField(values, "path")
		if path == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing path")
		}
		content := stringField(values, "content")
		enc := stringField(values, "encoding")
		start := time.Now()
		size, err := p.manager.WriteText(connID, path, content, enc)
		if err != nil {
			p.recordLog("writeText", path, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("writeText", path, "ok", size, start, "")
		return map[string]any{"success": true, "size": size}, nil

	case "local/drives":
		return map[string]any{
			"drives":     ftpclient.ListLocalDrives(),
			"defaultDir": ftpclient.DefaultLocalDir(),
		}, nil

	case "local/list":
		path := stringField(values, "path")
		res, err := ftpclient.ListLocalDir(path)
		if err != nil {
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		return res, nil

	case "local/mkdir":
		path := stringField(values, "path")
		if path == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing path")
		}
		start := time.Now()
		if err := ftpclient.MakeLocalDir(path); err != nil {
			p.recordLog("localMkdir", path, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("localMkdir", path, "ok", 0, start, "")
		return map[string]any{"success": true}, nil

	case "local/rename":
		from := stringField(values, "from")
		to := stringField(values, "to")
		if from == "" || to == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing from/to path")
		}
		start := time.Now()
		if err := ftpclient.RenameLocal(from, to); err != nil {
			p.recordLog("localRename", from+" -> "+to, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("localRename", from+" -> "+to, "ok", 0, start, "")
		return map[string]any{"success": true}, nil

	case "local/delete":
		path := stringField(values, "path")
		if path == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing path")
		}
		recursive := boolField(values, "recursive", false)
		start := time.Now()
		if err := ftpclient.DeleteLocal(path, recursive); err != nil {
			p.recordLog("localDelete", path, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("localDelete", path, "ok", 0, start, "")
		return map[string]any{"success": true}, nil

	case "ftp/uploadFile":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		localPath := stringField(values, "localPath")
		remotePath := stringField(values, "remotePath")
		conflict := stringField(values, "conflict")
		transferID := stringField(values, "transferId")
		if localPath == "" || remotePath == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing localPath/remotePath")
		}
		start := time.Now()
		onProg := func(written, total int64) {
			if emitter != nil {
				pct := 0
				if total > 0 {
					pct = int(written * 100 / total)
				}
				_ = emitter.Event("ftp/transferProgress", map[string]any{
					"connectionId": connID,
					"transferId":   transferID,
					"direction":    "upload",
					"path":         remotePath,
					"written":      written,
					"total":        total,
					"percent":      pct,
				})
			}
		}
		size, finalRemote, skipped, err := p.manager.UploadFileWithOptions(connID, localPath, remotePath, conflict, transferID, onProg)
		if err != nil {
			p.recordLog("upload", remotePath, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		status := "ok"
		msg := ""
		if skipped {
			status = "skipped"
			msg = "conflict=" + conflict
		}
		p.recordLog("upload", finalRemote, status, size, start, msg)
		return map[string]any{"success": true, "size": size, "remotePath": finalRemote, "skipped": skipped}, nil

	case "ftp/downloadFile":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		remotePath := stringField(values, "remotePath")
		localPath := stringField(values, "localPath")
		conflict := stringField(values, "conflict")
		transferID := stringField(values, "transferId")
		if remotePath == "" || localPath == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing remotePath/localPath")
		}
		start := time.Now()
		onProg := func(written, total int64) {
			if emitter != nil {
				pct := 0
				if total > 0 {
					pct = int(written * 100 / total)
				}
				_ = emitter.Event("ftp/transferProgress", map[string]any{
					"connectionId": connID,
					"transferId":   transferID,
					"direction":    "download",
					"path":         remotePath,
					"written":      written,
					"total":        total,
					"percent":      pct,
				})
			}
		}
		size, finalLocal, skipped, err := p.manager.DownloadFileWithOptions(connID, remotePath, localPath, conflict, transferID, onProg)
		if err != nil {
			p.recordLog("download", remotePath, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		status := "ok"
		msg := ""
		if skipped {
			status = "skipped"
			msg = "conflict=" + conflict
		}
		p.recordLog("download", remotePath, status, size, start, msg)
		return map[string]any{"success": true, "size": size, "localPath": finalLocal, "skipped": skipped}, nil

	case "ftp/uploadDir":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		localDir := stringField(values, "localDir")
		remoteDir := stringField(values, "remoteDir")
		conflict := stringField(values, "conflict")
		transferID := stringField(values, "transferId")
		if localDir == "" || remoteDir == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing localDir/remoteDir")
		}
		start := time.Now()
		onProg := func(file string, written, total int64) {
			if emitter != nil {
				pct := 0
				if total > 0 {
					pct = int(written * 100 / total)
				}
				_ = emitter.Event("ftp/transferProgress", map[string]any{
					"connectionId": connID,
					"transferId":   transferID,
					"direction":    "upload",
					"path":         file,
					"written":      written,
					"total":        total,
					"percent":      pct,
				})
			}
		}
		res, err := p.manager.UploadDir(connID, localDir, remoteDir, conflict, transferID, onProg)
		if err != nil {
			p.recordLog("uploadDir", remoteDir, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		status := "ok"
		if res.Failed > 0 {
			status = "error"
		}
		p.recordLog("uploadDir", remoteDir, status, 0, start, "")
		return res, nil

	case "ftp/downloadDir":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		remoteDir := stringField(values, "remoteDir")
		localDir := stringField(values, "localDir")
		conflict := stringField(values, "conflict")
		transferID := stringField(values, "transferId")
		if remoteDir == "" || localDir == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing remoteDir/localDir")
		}
		start := time.Now()
		onProg := func(file string, written, total int64) {
			if emitter != nil {
				pct := 0
				if total > 0 {
					pct = int(written * 100 / total)
				}
				_ = emitter.Event("ftp/transferProgress", map[string]any{
					"connectionId": connID,
					"transferId":   transferID,
					"direction":    "download",
					"path":         file,
					"written":      written,
					"total":        total,
					"percent":      pct,
				})
			}
		}
		res, err := p.manager.DownloadDir(connID, remoteDir, localDir, conflict, transferID, onProg)
		if err != nil {
			p.recordLog("downloadDir", remoteDir, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		status := "ok"
		if res.Failed > 0 {
			status = "error"
		}
		p.recordLog("downloadDir", remoteDir, status, 0, start, "")
		return res, nil

	case "ftp/uploadBase64":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		remotePath := stringField(values, "remotePath")
		dataBase64 := stringField(values, "dataBase64")
		conflict := stringField(values, "conflict")
		if remotePath == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing remotePath")
		}
		start := time.Now()
		size, finalRemote, skipped, err := p.manager.UploadBase64WithOptions(connID, remotePath, dataBase64, conflict)
		if err != nil {
			p.recordLog("upload", remotePath, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		status := "ok"
		msg := "inline"
		if skipped {
			status = "skipped"
			msg = "inline conflict=" + conflict
		}
		p.recordLog("upload", finalRemote, status, size, start, msg)
		return map[string]any{"success": true, "size": size, "remotePath": finalRemote, "skipped": skipped}, nil

	case "ftp/downloadBase64":
		connID, perr := requireConnectionID(values)
		if perr != nil {
			return nil, perr
		}
		remotePath := stringField(values, "remotePath")
		if remotePath == "" {
			return nil, dbxpluginsdk.NewError(-32602, "Missing remotePath")
		}
		maxBytes := int64Field(values, "maxBytes", ftpclient.DefaultMaxBase64Bytes)
		start := time.Now()
		encoded, size, err := p.manager.DownloadBase64(connID, remotePath, maxBytes)
		if err != nil {
			p.recordLog("download", remotePath, "error", 0, start, err.Error())
			return nil, dbxpluginsdk.NewError(-32000, err.Error())
		}
		p.recordLog("download", remotePath, "ok", size, start, "")
		return map[string]any{"dataBase64": encoded, "size": size}, nil

	default:
		return nil, dbxpluginsdk.MethodNotFound(method)
	}
}

func (p *ftpPlugin) recordLog(action, target, status string, size int64, start time.Time, message string) {
	p.manager.Store().AppendLog(ftpclient.LogEntry{
		Action:   action,
		Target:   target,
		Status:   status,
		Size:     size,
		Duration: time.Since(start).Milliseconds(),
		Message:  message,
	})
}

func parseConnectionParam(values map[string]any) (ftpclient.Config, error) {
	conn, ok := values["connection"].(map[string]any)
	if !ok {
		return ftpclient.Config{}, errMissingConnection
	}
	cfg, err := ftpclient.ParseConfig(conn)
	if err != nil {
		return cfg, err
	}
	// Honor DBX runtime endpoint override (SSH jump / SOCKS / HTTP proxy layers)
	// while keeping the logical host for TLS ServerName verification.
	if rt, ok := values["runtime"].(map[string]any); ok {
		if rh, ok := rt["host"].(string); ok && strings.TrimSpace(rh) != "" {
			cfg.Host = strings.TrimSpace(rh)
		}
		if rp, ok := rt["port"].(float64); ok && rp > 0 && rp <= 65535 {
			cfg.Port = int(rp)
		}
	}
	return cfg, nil
}

var errMissingConnection = errStatic("missing connection object")

type errStatic string

func (e errStatic) Error() string { return string(e) }

func extractConnectionID(values map[string]any) (string, *dbxpluginsdk.PluginError) {
	if conn, ok := values["connection"].(map[string]any); ok {
		if id, ok := conn["id"].(string); ok && id != "" {
			return id, nil
		}
	}
	if id := stringField(values, "connectionId"); id != "" {
		return id, nil
	}
	return "", dbxpluginsdk.NewError(-32602, "Missing connection id")
}

func requireConnectionID(values map[string]any) (string, *dbxpluginsdk.PluginError) {
	return extractConnectionID(values)
}

func stringField(values map[string]any, key string) string {
	if v, ok := values[key].(string); ok {
		return v
	}
	return ""
}

func boolField(values map[string]any, key string, fallback bool) bool {
	if v, ok := values[key].(bool); ok {
		return v
	}
	return fallback
}

func int64Field(values map[string]any, key string, fallback int64) int64 {
	if v, ok := values[key].(float64); ok {
		return int64(v)
	}
	return fallback
}

func main() {
	metadata := dbxpluginsdk.Metadata{
		ID:           pluginID,
		Version:      pluginVersion,
		Capabilities: []string{"connections"},
	}
	server := dbxpluginsdk.NewServer(metadata, &ftpPlugin{
		manager: ftpclient.NewManager(),
	}).WithTransport(dbxpluginsdk.TransportFramed)
	if err := server.Serve(); err != nil {
		log.Fatal(err)
	}
}
