package ftpclient

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
)

const (
	ProtocolAuto         = "auto"
	ProtocolFTP          = "ftp"
	ProtocolFTPSExplicit = "ftps-explicit"
	ProtocolFTPSImplicit = "ftps-implicit"

	EncodingUTF8    = "utf-8"
	EncodingGBK     = "gbk"
	EncodingGB18030 = "gb18030"
)

// Config holds normalized FTP / FTPS connection parameters.
type Config struct {
	ID            string
	Name          string
	Protocol      string
	Host          string
	Port          int
	LogicalHost   string
	LogicalPort   int
	TLSServerName string
	Anonymous     bool
	Username      string
	Password      string
	RemoteDir     string
	Encoding      string
	DisableMLSD   bool
	IgnorePASVIP  bool
	DisableEPSV   bool
	TLSSkipVerify bool
	TLSMinVersion string
	TimeoutSec    int
}

// ParseConfig extracts Config from a DBX connection map (supporting DBX host's
// external_config / connection_secrets as well as config / secrets aliases).
func ParseConfig(conn map[string]any) (Config, error) {
	if conn == nil {
		return Config{}, fmt.Errorf("missing connection parameters")
	}

	extCfg, _ := conn["external_config"].(map[string]any)
	nested, _ := conn["config"].(map[string]any)
	connSecrets, _ := conn["connection_secrets"].(map[string]any)
	secrets, _ := conn["secrets"].(map[string]any)

	getAny := func(key string) (any, bool) {
		if v, ok := conn[key]; ok && v != nil {
			return v, true
		}
		if extCfg != nil {
			if v, ok := extCfg[key]; ok && v != nil {
				return v, true
			}
		}
		if nested != nil {
			if v, ok := nested[key]; ok && v != nil {
				return v, true
			}
		}
		return nil, false
	}

	getString := func(key, fallback string) string {
		if v, ok := getAny(key); ok {
			if s, ok := v.(string); ok {
				return strings.TrimSpace(s)
			}
		}
		return fallback
	}

	getSecret := func(key string) string {
		for _, m := range []map[string]any{conn, connSecrets, secrets, extCfg, nested} {
			if m == nil {
				continue
			}
			if v, ok := m[key]; ok {
				if s, ok := v.(string); ok && s != "" {
					return s
				}
			}
		}
		return ""
	}

	getBool := func(key string, fallback bool) bool {
		if v, ok := getAny(key); ok {
			switch b := v.(type) {
			case bool:
				return b
			case string:
				parsed, err := strconv.ParseBool(strings.TrimSpace(b))
				if err == nil {
					return parsed
				}
			}
		}
		return fallback
	}

	getInt := func(key string, fallback int) int {
		if v, ok := getAny(key); ok {
			switch n := v.(type) {
			case float64:
				return int(n)
			case int:
				return n
			case string:
				parsed, err := strconv.Atoi(strings.TrimSpace(n))
				if err == nil {
					return parsed
				}
			}
		}
		return fallback
	}

	protocol := strings.ToLower(getString("protocol", ProtocolAuto))
	switch protocol {
	case ProtocolAuto, ProtocolFTP, ProtocolFTPSExplicit, ProtocolFTPSImplicit:
	default:
		protocol = ProtocolAuto
	}

	defaultPort := 21
	if protocol == ProtocolFTPSImplicit {
		defaultPort = 990
	}

	host := getString("host", "")
	if host == "" {
		return Config{}, fmt.Errorf("host is required")
	}

	port := getInt("port", defaultPort)
	if port <= 0 || port > 65535 {
		port = defaultPort
	}

	enc := strings.ToLower(getString("encoding", EncodingUTF8))
	switch enc {
	case EncodingUTF8, EncodingGBK, EncodingGB18030:
	default:
		enc = EncodingUTF8
	}

	timeout := getInt("connect_timeout_secs", 0)
	if timeout <= 0 {
		timeout = getInt("timeout_sec", 20)
	}
	if timeout < 3 {
		timeout = 3
	}
	if timeout > 300 {
		timeout = 300
	}

	tlsMin := getString("tls_min_version", "1.2")
	switch tlsMin {
	case "1.0", "1.1", "1.2":
	default:
		tlsMin = "1.2"
	}

	// Empty remote_dir means "use the server's login PWD" instead of forcing "/".
	remoteDir := getString("remote_dir", "")
	if remoteDir != "" {
		remoteDir = NormalizeRemotePath(remoteDir)
	}

	anonymous := getBool("anonymous", false)
	username := getString("username", "")
	password := getSecret("password")
	if anonymous {
		username = "anonymous"
		if password == "" {
			password = "anonymous@example.com"
		}
	}

	return Config{
		ID:            getString("id", ""),
		Name:          getString("name", host),
		Protocol:      protocol,
		Host:          host,
		Port:          port,
		LogicalHost:   host,
		LogicalPort:   port,
		TLSServerName: host,
		Anonymous:     anonymous,
		Username:      username,
		Password:      password,
		RemoteDir:     remoteDir,
		Encoding:      enc,
		DisableMLSD:   getBool("disable_mlsd", true),
		IgnorePASVIP:  getBool("ignore_pasv_ip", false),
		DisableEPSV:   getBool("disable_epsv", true),
		TLSSkipVerify: getBool("tls_skip_verify", false),
		TLSMinVersion: tlsMin,
		TimeoutSec:    timeout,
	}, nil
}

func (c Config) Timeout() time.Duration {
	return time.Duration(c.TimeoutSec) * time.Second
}

func (c Config) Address() string {
	return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
}

func (c Config) LogicalAddress() string {
	h := c.LogicalHost
	if h == "" {
		h = c.Host
	}
	p := c.LogicalPort
	if p <= 0 {
		p = c.Port
	}
	return net.JoinHostPort(strings.ToLower(h), strconv.Itoa(p))
}

// ProfileKey uniquely scopes cached EndpointProfile entries per logical server + user
// so different accounts or DBX runtime tunnels never collide.
func (c Config) ProfileKey() string {
	user := strings.ToLower(strings.TrimSpace(c.Username))
	if c.Anonymous || user == "" {
		user = "anonymous"
	}
	return c.LogicalAddress() + "::" + user
}

func (c Config) BuildTLSConfig() *tls.Config {
	minVersion := uint16(tls.VersionTLS12)
	switch c.TLSMinVersion {
	case "1.0":
		minVersion = tls.VersionTLS10
	case "1.1":
		minVersion = tls.VersionTLS11
	}
	serverName := c.TLSServerName
	if serverName == "" {
		serverName = c.Host
	}
	return &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: c.TLSSkipVerify,
		MinVersion:         minVersion,
		// Enable TLS session reuse for FTPS servers (e.g. FileZilla / vsftpd).
		ClientSessionCache: tls.NewLRUClientSessionCache(16),
	}
}

func (c Config) SanitizedInfo() map[string]any {
	return map[string]any{
		"id":            c.ID,
		"name":          c.Name,
		"protocol":      c.Protocol,
		"host":          c.Host,
		"port":          c.Port,
		"anonymous":     c.Anonymous,
		"username":      c.Username,
		"remoteDir":     c.RemoteDir,
		"encoding":      c.Encoding,
		"disableMlsd":   c.DisableMLSD,
		"ignorePasvIp":  c.IgnorePASVIP,
		"disableEpsv":   c.DisableEPSV,
		"tlsSkipVerify": c.TLSSkipVerify,
		"tlsMinVersion": c.TLSMinVersion,
		"timeoutSec":    c.TimeoutSec,
	}
}

func textEncoding(name string) encoding.Encoding {
	switch strings.ToLower(name) {
	case EncodingGBK:
		return simplifiedchinese.GBK
	case EncodingGB18030:
		return simplifiedchinese.GB18030
	default:
		return nil
	}
}

// EncodeRemote converts a UTF-8 string into the server's configured filename encoding.
func EncodeRemote(s string, encName string) string {
	enc := textEncoding(encName)
	if enc == nil {
		return s
	}
	out, err := enc.NewEncoder().String(s)
	if err != nil {
		return s
	}
	return out
}

// DecodeRemote converts a string from the server's configured filename encoding to UTF-8.
// If encName is utf-8 (or empty) and the wire bytes are not valid UTF-8, it falls back
// automatically to GB18030 (superset of GBK) so Windows Chinese paths never turn into "".
func DecodeRemote(s string, encName string) string {
	enc := textEncoding(encName)
	if enc == nil {
		if utf8.ValidString(s) {
			return s
		}
		if out, err := simplifiedchinese.GB18030.NewDecoder().String(s); err == nil {
			return out
		}
		return s
	}
	out, err := enc.NewDecoder().String(s)
	if err != nil {
		return s
	}
	return out
}

// DetectWireEncoding inspects raw server bytes (e.g. from PWD) and returns
// "gb18030" when invalid UTF-8 bytes are detected, otherwise returns fallback.
func DetectWireEncoding(raw string, fallback string) string {
	if raw != "" && !utf8.ValidString(raw) {
		return EncodingGB18030
	}
	if fallback == "" {
		return EncodingUTF8
	}
	return fallback
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}

// DecodeBytes decodes raw file bytes to a UTF-8 string using the requested encoding.
// When encName is "" or "auto", valid UTF-8 (with UTF-8 BOM stripped) stays UTF-8
// and invalid UTF-8 falls back to GB18030 (superset of GBK).
func DecodeBytes(data []byte, encName string) (string, string) {
	encName = strings.ToLower(strings.TrimSpace(encName))
	if encName == "" || encName == "auto" {
		if utf8.Valid(data) {
			if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
				data = data[3:]
			}
			return string(data), EncodingUTF8
		}
		if decoded, err := simplifiedchinese.GB18030.NewDecoder().Bytes(data); err == nil {
			return string(decoded), EncodingGB18030
		}
		return string(data), EncodingUTF8
	}
	if encName == EncodingUTF8 && len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}
	if enc := textEncoding(encName); enc != nil {
		if decoded, err := enc.NewDecoder().Bytes(data); err == nil {
			return string(decoded), encName
		}
	}
	return string(data), EncodingUTF8
}

// EncodeBytes encodes a UTF-8 string to raw bytes in the requested encoding.
func EncodeBytes(content string, encName string) ([]byte, error) {
	encName = strings.ToLower(strings.TrimSpace(encName))
	if enc := textEncoding(encName); enc != nil {
		return enc.NewEncoder().Bytes([]byte(content))
	}
	return []byte(content), nil
}

// NormalizeRemotePath normalizes remote FTP paths to POSIX slash form.
func NormalizeRemotePath(p string) string {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	parts := strings.Split(p, "/")
	cleaned := make([]string, 0, len(parts))
	for _, part := range parts {
		switch part {
		case "", ".":
			continue
		case "..":
			if len(cleaned) > 0 {
				cleaned = cleaned[:len(cleaned)-1]
			}
		default:
			cleaned = append(cleaned, part)
		}
	}
	if len(cleaned) == 0 {
		return "/"
	}
	return "/" + strings.Join(cleaned, "/")
}

// JoinRemotePath joins a directory and child entry name cleanly.
func JoinRemotePath(dir, name string) string {
	dir = NormalizeRemotePath(dir)
	name = strings.TrimLeft(strings.ReplaceAll(name, "\\", "/"), "/")
	if name == "" {
		return dir
	}
	if dir == "/" {
		return "/" + name
	}
	return dir + "/" + name
}
