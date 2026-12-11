// Package portal contains the LAN-only web portal: a small embedded web
// page that replaces terminal editing of mediamtx.yml. Edits are written
// to the configuration file itself (so they persist across restarts) and
// the existing configuration watcher hot-reloads them.
package portal

import (
	"context"
	"crypto/subtle"
	_ "embed"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"go.yaml.in/yaml/v3"

	"github.com/bluenviron/mediamtx/internal/conf"
	"github.com/bluenviron/mediamtx/internal/defs"
	"github.com/bluenviron/mediamtx/internal/logger"
	"github.com/bluenviron/mediamtx/internal/protocols/httpp"
)

//go:embed index.html
var indexHTML []byte

type portalParent interface {
	logger.Writer
	OnFatalError(context.Context, error)
}

// Server is the web portal server.
type Server struct {
	Address      string
	User         string
	Pass         string
	AllowRemote  bool
	ConfPath     string
	Version      string
	Started      time.Time
	ReadTimeout  conf.Duration
	WriteTimeout conf.Duration
	DumpPackets  bool
	PathManager  defs.APIPathManager
	Parent       portalParent

	httpServer *httpp.Server
	editMutex  sync.Mutex
}

// Initialize initializes the portal.
func (s *Server) Initialize() error {
	router := s.router()

	s.httpServer = &httpp.Server{
		Address:           s.Address,
		DumpPackets:       s.DumpPackets,
		DumpPacketsPrefix: "portal_server_conn",
		ReadTimeout:       time.Duration(s.ReadTimeout),
		WriteTimeout:      time.Duration(s.WriteTimeout),
		Handler:           router,
		Parent:            s,
		OnListenError:     s.onListenError,
	}
	err := s.httpServer.Initialize()
	if err != nil {
		return err
	}

	s.Log(logger.Info, "started with listener on %s (TCP/HTTP)", s.Address)
	if s.AllowRemote {
		s.Log(logger.Warn, "portalAllowRemote is enabled: clients outside the local network can connect")
	}

	return nil
}

func (s *Server) router() *gin.Engine {
	router := gin.New()
	// never trust proxies: the LAN guard uses RemoteAddr only
	router.SetTrustedProxies(nil) //nolint:errcheck
	router.Use(s.middlewareSecurityHeaders)
	router.Use(s.middlewareLANGuard)
	router.Use(s.middlewareAuth)
	router.Use(s.middlewareCSRF)

	router.GET("/", s.onIndex)
	router.GET("/api/status", s.onStatus)
	router.GET("/api/config", s.onConfigGet)
	router.POST("/api/paths", s.onPathAdd)
	router.PATCH("/api/paths/*name", s.onPathPatch)
	router.DELETE("/api/paths/*name", s.onPathDelete)
	router.PATCH("/api/global", s.onGlobalPatch)
	router.PATCH("/api/path-defaults", s.onPathDefaultsPatch)
	router.GET("/api/users", s.onUsersGet)
	router.POST("/api/users", s.onUserAdd)
	router.PATCH("/api/users/:index", s.onUserPatch)
	router.DELETE("/api/users/:index", s.onUserDelete)
	router.GET("/api/raw", s.onRawGet)
	router.PUT("/api/raw", s.onRawPut)
	return router
}

// Close closes the portal.
func (s *Server) Close() {
	s.Log(logger.Info, "closing")
	s.httpServer.Close()
	s.Log(logger.Debug, "closed")
}

func (s *Server) onListenError(ctx context.Context, err error) {
	s.Log(logger.Error, "%s", err)
	s.Parent.OnFatalError(ctx, err)
}

// Log implements logger.Writer.
func (s *Server) Log(level logger.Level, format string, args ...any) {
	s.Parent.Log(level, "[portal] "+format, args...)
}

func (s *Server) file() *configFile {
	return &configFile{path: s.ConfPath}
}

func writeError(ctx *gin.Context, status int, err error) {
	ctx.AbortWithStatusJSON(status, gin.H{"error": err.Error()})
}

func (s *Server) middlewareSecurityHeaders(ctx *gin.Context) {
	ctx.Header("X-Content-Type-Options", "nosniff")
	ctx.Header("X-Frame-Options", "DENY")
	ctx.Header("Referrer-Policy", "no-referrer")
	ctx.Header("Content-Security-Policy",
		"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "+
			"img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
	ctx.Next()
}

// isLANAddress reports whether ip belongs to the local network: loopback,
// private (RFC1918 / ULA), link-local, or CGNAT 100.64.0.0/10 (Tailscale).
func isLANAddress(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// 100.64.0.0/10
		if ip4[0] == 100 && ip4[1]&0xc0 == 64 {
			return true
		}
	}
	return false
}

// isLANHost reports whether the Host header names a local address: an IP
// literal, localhost, a single-label hostname, or a local suffix. A public
// FQDN is rejected, which stops DNS-rebinding pages (whose Host is the
// attacker's domain) from reading the portal through a LAN browser.
func isLANHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil || host == "localhost" || !strings.Contains(host, ".") {
		return true
	}
	for _, suffix := range []string{".local", ".lan", ".home", ".internal", ".ts.net"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

func (s *Server) middlewareLANGuard(ctx *gin.Context) {
	if s.AllowRemote {
		ctx.Next()
		return
	}

	// RemoteAddr only: X-Forwarded-For is never trusted here.
	host, _, err := net.SplitHostPort(ctx.Request.RemoteAddr)
	if err != nil {
		host = ctx.Request.RemoteAddr
	}

	if !isLANAddress(net.ParseIP(host)) || !isLANHost(ctx.Request.Host) {
		writeError(ctx, http.StatusForbidden,
			fmt.Errorf("portal is only accessible from the local network"))
		return
	}
	ctx.Next()
}

func (s *Server) middlewareAuth(ctx *gin.Context) {
	if s.User == "" && s.Pass == "" {
		ctx.Next()
		return
	}

	user, pass, ok := ctx.Request.BasicAuth()
	userOK := subtle.ConstantTimeCompare([]byte(user), []byte(s.User)) == 1
	passOK := subtle.ConstantTimeCompare([]byte(pass), []byte(s.Pass)) == 1
	if !ok || !userOK || !passOK {
		ctx.Header("WWW-Authenticate", `Basic realm="mediamtx-portal"`)
		writeError(ctx, http.StatusUnauthorized, fmt.Errorf("authentication required"))
		return
	}
	ctx.Next()
}

func (s *Server) middlewareCSRF(ctx *gin.Context) {
	if ctx.Request.Method == http.MethodGet ||
		ctx.Request.Method == http.MethodHead ||
		ctx.Request.Method == http.MethodOptions {
		ctx.Next()
		return
	}

	if ctx.GetHeader("X-Portal-Request") != "1" {
		writeError(ctx, http.StatusForbidden, fmt.Errorf("missing X-Portal-Request header"))
		return
	}

	for _, header := range []string{"Origin", "Referer"} {
		value := ctx.GetHeader(header)
		if value == "" {
			continue
		}
		u, err := url.Parse(value)
		if err != nil || u.Host != ctx.Request.Host {
			writeError(ctx, http.StatusForbidden, fmt.Errorf("cross-origin request rejected"))
			return
		}
	}
	ctx.Next()
}

func (s *Server) onIndex(ctx *gin.Context) {
	ctx.Data(http.StatusOK, "text/html; charset=utf-8", indexHTML)
}

func decodeJSONBody(ctx *gin.Context) (map[string]any, error) {
	dec := json.NewDecoder(ctx.Request.Body)
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("invalid JSON body: %w", err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// edit runs a config-file edit under the edit mutex.
func (s *Server) edit(ctx *gin.Context, mutator func(root *yaml.Node) error) bool {
	s.editMutex.Lock()
	defer s.editMutex.Unlock()

	if err := s.file().edit(mutator); err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return false
	}
	ctx.JSON(http.StatusOK, gin.H{"ok": true})
	return true
}

func (s *Server) onStatus(ctx *gin.Context) {
	paths := []gin.H{}
	if s.PathManager != nil {
		if list, err := s.PathManager.APIPathsList(); err == nil && list != nil {
			for _, p := range list.Items {
				sourceType := ""
				if p.Source != nil {
					sourceType = string(p.Source.Type)
				}
				paths = append(paths, gin.H{
					"name":      p.Name,
					"confName":  p.ConfName,
					"available": p.Available,
					"online":    p.Online,
					"readers":   p.ReaderCount,
					"source":    sourceType,
					"recording": p.Recording,
					"inbound":   p.InboundBytes,
					"outbound":  p.OutboundBytes,
				})
			}
		}
	}

	protocols := gin.H{}
	if c, _, err := conf.Load(s.ConfPath, nil, nil); err == nil {
		protocols = gin.H{
			"rtsp":     gin.H{"enabled": c.RTSP, "address": c.RTSPAddress},
			"rtmp":     gin.H{"enabled": c.RTMP, "address": c.RTMPAddress},
			"hls":      gin.H{"enabled": c.HLS, "address": c.HLSAddress},
			"webrtc":   gin.H{"enabled": c.WebRTC, "address": c.WebRTCAddress},
			"srt":      gin.H{"enabled": c.SRT, "address": c.SRTAddress},
			"moq":      gin.H{"enabled": c.MoQ, "address": c.MoQHTTP2Address},
			"api":      gin.H{"enabled": c.API, "address": c.APIAddress},
			"metrics":  gin.H{"enabled": c.Metrics, "address": c.MetricsAddress},
			"playback": gin.H{"enabled": c.Playback, "address": c.PlaybackAddress},
			"portal":   gin.H{"enabled": c.Portal, "address": c.PortalAddress},
		}
	}

	ctx.JSON(http.StatusOK, gin.H{
		"version":        s.Version,
		"started":        s.Started,
		"confPath":       s.ConfPath,
		"editingEnabled": s.ConfPath != "",
		"allowRemote":    s.AllowRemote,
		"authEnabled":    s.User != "" && s.Pass != "",
		"paths":          paths,
		"protocols":      protocols,
	})
}

func (s *Server) onConfigGet(ctx *gin.Context) {
	out, err := s.file().decodeRedacted()
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	ctx.JSON(http.StatusOK, out)
}

func validatePathName(name string) error {
	if name == "all_others" || name == "all" || strings.HasPrefix(name, "~") {
		if name == "" {
			return fmt.Errorf("path name cannot be empty")
		}
		return nil
	}
	return conf.IsValidPathName(name)
}

func fieldsFrom(body map[string]any) (map[string]any, error) {
	raw, ok := body["fields"]
	if !ok || raw == nil {
		return map[string]any{}, nil
	}
	fields, ok := raw.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("'fields' must be an object")
	}
	return fields, nil
}

// restoreSecrets puts saved secrets back into a value being saved
// wherever the redaction placeholder came back unchanged. oldV is the
// corresponding value currently in the file (nil for a new entry).
// Returns false after writing an error response.
func (s *Server) restoreSecrets(ctx *gin.Context, newV any, oldV any, key string) (any, bool) {
	restored, err := restoreValue(newV, oldV, key)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return nil, false
	}
	return restored, true
}

// currentConfig decodes the file as-is (with secrets) for restore
// lookups. A broken file yields an empty config: placeholders then
// fail to restore, and the edit itself fails to parse the file.
func (s *Server) currentConfig() map[string]any {
	cfg, err := s.file().decode()
	if err != nil {
		return map[string]any{}
	}
	return cfg
}

func (s *Server) onPathAdd(ctx *gin.Context) {
	body, err := decodeJSONBody(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	name, _ := body["name"].(string)
	name = strings.TrimSpace(name)
	if err := validatePathName(name); err != nil {
		writeError(ctx, http.StatusBadRequest, fmt.Errorf("invalid path name: %w", err))
		return
	}
	fields, err := fieldsFrom(body)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	restored, ok := s.restoreSecrets(ctx, fields, nil, "")
	if !ok {
		return
	}
	fields = restored.(map[string]any)

	s.edit(ctx, func(root *yaml.Node) error {
		paths, err := ensureMapping(root, "paths")
		if err != nil {
			return err
		}
		if mapGet(paths, name) != nil {
			return fmt.Errorf("path %q already exists", name)
		}
		if len(fields) == 0 {
			paths.Content = append(paths.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: name},
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"})
			return nil
		}
		mapSet(paths, name, fields)
		return nil
	})
}

func pathNameParam(ctx *gin.Context) string {
	return strings.TrimPrefix(ctx.Param("name"), "/")
}

func (s *Server) onPathPatch(ctx *gin.Context) {
	name := pathNameParam(ctx)
	body, err := decodeJSONBody(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	fields, err := fieldsFrom(body)
	if err != nil {
		// also accept a bare fields object
		fields = body
	}
	var oldPath any
	if paths, ok := s.currentConfig()["paths"].(map[string]any); ok {
		oldPath = paths[name]
	}
	restored, ok := s.restoreSecrets(ctx, fields, oldPath, "")
	if !ok {
		return
	}
	fields = restored.(map[string]any)

	s.edit(ctx, func(root *yaml.Node) error {
		paths, err := ensureMapping(root, "paths")
		if err != nil {
			return err
		}
		existing := mapGet(paths, name)
		if existing == nil {
			return fmt.Errorf("path %q not found", name)
		}
		if existing.Kind == yaml.ScalarNode && existing.Tag == "!!null" {
			existing.Kind = yaml.MappingNode
			existing.Tag = "!!map"
			existing.Value = ""
			existing.Content = nil
		}
		if existing.Kind != yaml.MappingNode {
			return fmt.Errorf("path %q is not a mapping in the configuration file", name)
		}
		for key, value := range fields {
			mapSet(existing, key, value) // nil deletes the key
		}
		return nil
	})
}

func (s *Server) onPathDelete(ctx *gin.Context) {
	name := pathNameParam(ctx)
	s.edit(ctx, func(root *yaml.Node) error {
		paths, err := ensureMapping(root, "paths")
		if err != nil {
			return err
		}
		if !mapDelete(paths, name) {
			return fmt.Errorf("path %q not found", name)
		}
		return nil
	})
}

func (s *Server) onGlobalPatch(ctx *gin.Context) {
	body, err := decodeJSONBody(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	for key := range body {
		switch key {
		case "paths", "pathDefaults", "authInternalUsers":
			writeError(ctx, http.StatusBadRequest,
				fmt.Errorf("'%s' cannot be changed here, use its dedicated section", key))
			return
		}
	}

	restored, ok := s.restoreSecrets(ctx, body, s.currentConfig(), "")
	if !ok {
		return
	}
	body = restored.(map[string]any)

	s.edit(ctx, func(root *yaml.Node) error {
		for key, value := range body {
			mapSet(root, key, value)
		}
		return nil
	})
}

func (s *Server) onPathDefaultsPatch(ctx *gin.Context) {
	body, err := decodeJSONBody(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}

	restored, ok := s.restoreSecrets(ctx, body, s.currentConfig()["pathDefaults"], "")
	if !ok {
		return
	}
	body = restored.(map[string]any)

	s.edit(ctx, func(root *yaml.Node) error {
		defaults, err := ensureMapping(root, "pathDefaults")
		if err != nil {
			return err
		}
		for key, value := range body {
			mapSet(defaults, key, value)
		}
		return nil
	})
}

func (s *Server) onUsersGet(ctx *gin.Context) {
	cfg, err := s.file().decodeRedacted()
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	ctx.JSON(http.StatusOK, gin.H{"users": cfg["authInternalUsers"]})
}

func userFromBody(body map[string]any) (map[string]any, error) {
	user, _ := body["user"].(string)
	if strings.TrimSpace(user) == "" {
		return nil, fmt.Errorf("'user' is required")
	}
	out := map[string]any{"user": user}
	if pass, ok := body["pass"]; ok {
		out["pass"] = pass
	}
	if ips, ok := body["ips"]; ok && ips != nil {
		out["ips"] = ips
	}
	if perms, ok := body["permissions"]; ok && perms != nil {
		out["permissions"] = perms
	}
	return out, nil
}

func (s *Server) onUserAdd(ctx *gin.Context) {
	body, err := decodeJSONBody(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	user, err := userFromBody(body)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	restored, ok := s.restoreSecrets(ctx, user, nil, "")
	if !ok {
		return
	}
	user = restored.(map[string]any)

	s.edit(ctx, func(root *yaml.Node) error {
		users, err := ensureSequence(root, "authInternalUsers")
		if err != nil {
			return err
		}
		users.Content = append(users.Content, valueToNode(user))
		return nil
	})
}

func userIndex(ctx *gin.Context) (int, error) {
	return strconv.Atoi(ctx.Param("index"))
}

func (s *Server) onUserPatch(ctx *gin.Context) {
	index, err := userIndex(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, fmt.Errorf("invalid user index"))
		return
	}
	body, err := decodeJSONBody(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	user, err := userFromBody(body)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	var oldUser any
	if users, ok := s.currentConfig()["authInternalUsers"].([]any); ok &&
		index >= 0 && index < len(users) {
		oldUser = users[index]
	}
	restored, ok := s.restoreSecrets(ctx, user, oldUser, "")
	if !ok {
		return
	}
	user = restored.(map[string]any)

	s.edit(ctx, func(root *yaml.Node) error {
		users, err := ensureSequence(root, "authInternalUsers")
		if err != nil {
			return err
		}
		if index < 0 || index >= len(users.Content) {
			return fmt.Errorf("user index %d not found", index)
		}
		users.Content[index] = valueToNode(user)
		return nil
	})
}

func (s *Server) onUserDelete(ctx *gin.Context) {
	index, err := userIndex(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, fmt.Errorf("invalid user index"))
		return
	}

	s.edit(ctx, func(root *yaml.Node) error {
		users, err := ensureSequence(root, "authInternalUsers")
		if err != nil {
			return err
		}
		if index < 0 || index >= len(users.Content) {
			return fmt.Errorf("user index %d not found", index)
		}
		users.Content = append(users.Content[:index], users.Content[index+1:]...)
		return nil
	})
}

func (s *Server) onRawGet(ctx *gin.Context) {
	content, err := s.file().rawRedacted()
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	ctx.JSON(http.StatusOK, gin.H{"content": content})
}

func (s *Server) onRawPut(ctx *gin.Context) {
	body, err := decodeJSONBody(ctx)
	if err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	content, ok := body["content"].(string)
	if !ok {
		writeError(ctx, http.StatusBadRequest, fmt.Errorf("'content' is required"))
		return
	}

	s.editMutex.Lock()
	defer s.editMutex.Unlock()
	if err := s.file().saveRawRestored([]byte(content)); err != nil {
		writeError(ctx, http.StatusBadRequest, err)
		return
	}
	ctx.JSON(http.StatusOK, gin.H{"ok": true})
}
