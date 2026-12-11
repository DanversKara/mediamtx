package portal

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"

	"github.com/bluenviron/mediamtx/internal/conf"
	"github.com/bluenviron/mediamtx/internal/logger"
)

type testParent struct{}

func (testParent) Log(_ logger.Level, _ string, _ ...any)  {}
func (testParent) OnFatalError(_ context.Context, _ error) {}

func testServer(t *testing.T, confContent string) (*Server, string) {
	t.Helper()
	gin.SetMode(gin.TestMode)

	dir := t.TempDir()
	confPath := filepath.Join(dir, "mediamtx.yml")
	require.NoError(t, os.WriteFile(confPath, []byte(confContent), 0o644))

	s := &Server{
		Address:      "127.0.0.1:0",
		ConfPath:     confPath,
		Version:      "test",
		Started:      time.Now(),
		ReadTimeout:  conf.Duration(10 * time.Second),
		WriteTimeout: conf.Duration(10 * time.Second),
		Parent:       testParent{},
	}
	return s, confPath
}

// handler builds the same router Initialize would, without listening.
func (s *Server) handler() http.Handler {
	return s.router()
}

func doReq(handler http.Handler, method string, target string, body string, remoteAddr string, headers map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.RemoteAddr = remoteAddr
	req.Host = "192.168.8.100:9995"
	if method != http.MethodGet {
		req.Header.Set("X-Portal-Request", "1")
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestLANGuard(t *testing.T) {
	for _, tc := range []struct {
		ip      string
		allowed bool
	}{
		{"127.0.0.1", true},
		{"::1", true},
		{"192.168.8.50", true},
		{"10.0.0.5", true},
		{"172.16.3.4", true},
		{"172.31.255.1", true},
		{"100.100.1.2", true}, // CGNAT / Tailscale
		{"100.64.0.1", true},
		{"169.254.1.1", true},
		{"fd00::1", true},
		{"8.8.8.8", false},
		{"203.0.113.5", false},
		{"172.32.0.1", false},
		{"100.128.0.1", false},
		{"1.1.1.1", false},
	} {
		require.Equal(t, tc.allowed, isLANAddress(net.ParseIP(tc.ip)), tc.ip)
	}
	require.False(t, isLANAddress(nil))

	s, _ := testServer(t, "paths:\n  all_others:\n")
	handler := s.handler()

	// public IP rejected even with a spoofed X-Forwarded-For
	rec := doReq(handler, http.MethodGet, "/", "", "8.8.8.8:1234",
		map[string]string{"X-Forwarded-For": "192.168.1.5"})
	require.Equal(t, http.StatusForbidden, rec.Code)

	rec = doReq(handler, http.MethodGet, "/", "", "192.168.8.50:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "MediaMTX Portal")

	// DNS rebinding: LAN client but public FQDN in Host is rejected
	req := httptest.NewRequest(http.MethodGet, "/api/config", nil)
	req.RemoteAddr = "192.168.8.50:1234"
	req.Host = "evil.example.com:9995"
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	// AllowRemote lets public IPs in
	s.AllowRemote = true
	rec = doReq(handler, http.MethodGet, "/", "", "8.8.8.8:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestAuthRequired(t *testing.T) {
	s, _ := testServer(t, "paths:\n  all_others:\n")
	s.User = "admin"
	s.Pass = "secret"
	handler := s.handler()

	rec := doReq(handler, http.MethodGet, "/", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusUnauthorized, rec.Code)
	require.Contains(t, rec.Header().Get("WWW-Authenticate"), `realm="mediamtx-portal"`)

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Host = "192.168.8.100:9995"
	req.SetBasicAuth("admin", "wrong")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	req = httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "127.0.0.1:1234"
	req.Host = "192.168.8.100:9995"
	req.SetBasicAuth("admin", "secret")
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
}

func TestCSRFHeaderRequired(t *testing.T) {
	s, confPath := testServer(t, "paths:\n  all_others:\n")
	handler := s.handler()

	req := httptest.NewRequest(http.MethodPost, "/api/paths",
		strings.NewReader(`{"name":"cam","fields":{"source":"publisher"}}`))
	req.RemoteAddr = "127.0.0.1:1234"
	req.Host = "192.168.8.100:9995"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusForbidden, rec.Code)

	byts, err := os.ReadFile(confPath)
	require.NoError(t, err)
	require.NotContains(t, string(byts), "cam")
}

const testConf = `# my precious comment
logLevel: info
rtspTransports: [udp, multicast, tcp]
paths:
  # the porch camera
  porch:
    source: rtsp://192.168.1.50/stream
  all_others:
`

func TestPathAddEditDeletePreservesComments(t *testing.T) {
	s, confPath := testServer(t, testConf)
	handler := s.handler()

	rec := doReq(handler, http.MethodPost, "/api/paths",
		`{"name":"cameras/gate","fields":{"source":"rtsp://192.168.1.51/stream","record":true}}`,
		"192.168.1.10:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	byts, err := os.ReadFile(confPath)
	require.NoError(t, err)
	require.Contains(t, string(byts), "# my precious comment")
	require.Contains(t, string(byts), "# the porch camera")
	require.Contains(t, string(byts), "cameras/gate:")
	require.Contains(t, string(byts), "rtsp://192.168.1.51/stream")

	// backup of the previous version exists
	bak, err := os.ReadFile(confPath + ".bak")
	require.NoError(t, err)
	require.Equal(t, testConf, string(bak))

	// duplicate add rejected
	rec = doReq(handler, http.MethodPost, "/api/paths",
		`{"name":"cameras/gate","fields":{}}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusBadRequest, rec.Code)

	// edit: change source, delete record key with null
	rec = doReq(handler, http.MethodPatch, "/api/paths/cameras/gate",
		`{"fields":{"source":"publisher","record":null,"maxReaders":3}}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	byts, err = os.ReadFile(confPath)
	require.NoError(t, err)
	require.Contains(t, string(byts), "source: publisher")
	require.Contains(t, string(byts), "maxReaders: 3")
	require.NotContains(t, string(byts), "record: true")

	// delete
	rec = doReq(handler, http.MethodDelete, "/api/paths/cameras/gate", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	byts, err = os.ReadFile(confPath)
	require.NoError(t, err)
	require.NotContains(t, string(byts), "cameras/gate")
	require.Contains(t, string(byts), "# my precious comment")
}

func TestPathForwardSaveAndClear(t *testing.T) {
	s, confPath := testServer(t, testConf)
	handler := s.handler()

	// add a camera forwarding over SRT to another house
	rec := doReq(handler, http.MethodPost, "/api/paths",
		`{"name":"friendcam","fields":{"source":"rtsp://192.168.1.60/stream",`+
			`"forward":[{"dest":"srt://203.0.113.9:8890?streamid=publish:friendcam&passphrase=long-secret"}]}}`,
		"192.168.1.10:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	byts, err := os.ReadFile(confPath)
	require.NoError(t, err)
	require.Contains(t, string(byts), "forward:")
	require.Contains(t, string(byts),
		"dest: srt://203.0.113.9:8890?streamid=publish:friendcam&passphrase=long-secret")

	// config endpoint round-trips the forward entry for the form
	rec = doReq(handler, http.MethodGet, "/api/config", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "srt://203.0.113.9:8890")

	// clearing the field removes forwarding
	rec = doReq(handler, http.MethodPatch, "/api/paths/friendcam",
		`{"fields":{"forward":[]}}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	byts, err = os.ReadFile(confPath)
	require.NoError(t, err)
	require.NotContains(t, string(byts), "203.0.113.9")
}

func TestInvalidGlobalRejectedFileUnchanged(t *testing.T) {
	s, confPath := testServer(t, testConf)
	handler := s.handler()

	for _, body := range []string{
		`{"logLevel":"bogus"}`,
		`{"noSuchKey":true}`,
		`{"readTimeout":"-5s"}`,
		`{"portalAllowRemote":true}`, // requires user+pass
		`{"paths":{}}`,               // dedicated endpoint only
	} {
		rec := doReq(handler, http.MethodPatch, "/api/global", body, "127.0.0.1:1234", nil)
		require.Equal(t, http.StatusBadRequest, rec.Code, body+" -> "+rec.Body.String())

		byts, err := os.ReadFile(confPath)
		require.NoError(t, err)
		require.Equal(t, testConf, string(byts), body)
	}
}

func TestGlobalAndUsersAndRaw(t *testing.T) {
	s, confPath := testServer(t, testConf)
	handler := s.handler()

	rec := doReq(handler, http.MethodPatch, "/api/global",
		`{"hls":false,"portalUser":"admin","portalPass":"secret"}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = doReq(handler, http.MethodPost, "/api/users",
		`{"user":"bob","pass":"bobpass","ips":["192.168.1.0/24"],`+
			`"permissions":[{"action":"read","path":"porch"}]}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	rec = doReq(handler, http.MethodGet, "/api/users", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), "bob")

	rec = doReq(handler, http.MethodPatch, "/api/users/0",
		`{"user":"bob","pass":"newpass","permissions":[{"action":"publish"}]}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	// raw: invalid rejected, file unchanged
	before, err := os.ReadFile(confPath)
	require.NoError(t, err)
	rec = doReq(handler, http.MethodPut, "/api/raw",
		`{"content":"logLevel: [unclosed"}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	after, err := os.ReadFile(confPath)
	require.NoError(t, err)
	require.Equal(t, before, after)

	// raw: valid saved
	rec = doReq(handler, http.MethodPut, "/api/raw",
		`{"content":"# replaced\npaths:\n  all_others:\n"}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	after, err = os.ReadFile(confPath)
	require.NoError(t, err)
	require.Contains(t, string(after), "# replaced")

	// status + config endpoints
	rec = doReq(handler, http.MethodGet, "/api/status", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"editingEnabled":true`)

	rec = doReq(handler, http.MethodGet, "/api/config", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), "all_others")
}

func TestNoConfFileEditingDisabled(t *testing.T) {
	gin.SetMode(gin.TestMode)
	s := &Server{
		Address:      "127.0.0.1:0",
		ConfPath:     "",
		ReadTimeout:  conf.Duration(10 * time.Second),
		WriteTimeout: conf.Duration(10 * time.Second),
		Parent:       testParent{},
	}
	handler := s.handler()

	rec := doReq(handler, http.MethodGet, "/api/status", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"editingEnabled":false`)

	rec = doReq(handler, http.MethodPost, "/api/paths",
		`{"name":"cam","fields":{}}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "no configuration file")
}
