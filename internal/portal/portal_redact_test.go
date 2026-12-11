package portal

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const secretConf = `logLevel: info
portalUser: admin
portalPass: portal-secret-pass
hlsCDNSecret: cdn-secret-value
webrtcICEServers2:
  - url: turn:turn.example.com:3478
    username: ice2user
    password: ice2pass
authInternalUsers:
  - user: bob
    pass: bob-secret-pass
    permissions:
      - action: read
        path: porch
paths:
  porch:
    source: rtsp://camuser:campass@192.168.1.50/stream
    srtReadPassphrase: read-passphrase-1
    whepBearerToken: whep-secret-token
    forward:
      - dest: srt://203.0.113.9:8890?streamid=publish:porch&passphrase=forward-secret-1
        whipBearerToken: whip-secret-token
  pub:
    source: publisher
    srtPublishPassphrase: publish-passphrase-1
`

var secretValues = []string{
	"portal-secret-pass",
	"cdn-secret-value",
	"ice2user", "ice2pass",
	"bob-secret-pass",
	"camuser", "campass",
	"read-passphrase-1",
	"whep-secret-token",
	"forward-secret-1",
	"whip-secret-token",
	"publish-passphrase-1",
}

func TestSecretsRedactedOnGet(t *testing.T) {
	s, _ := testServer(t, secretConf)
	handler := s.handler()

	for _, target := range []string{"/api/config", "/api/raw", "/api/users"} {
		rec := doReq(handler, http.MethodGet, target, "", "127.0.0.1:1234", nil)
		require.Equal(t, http.StatusOK, rec.Code, target)
		body := rec.Body.String()
		for _, secret := range secretValues {
			require.NotContains(t, body, secret, target+" leaks "+secret)
		}
		require.Contains(t, body, "redacted", target) // JSON escapes < >
	}

	// non-secret values still visible
	rec := doReq(handler, http.MethodGet, "/api/config", "", "127.0.0.1:1234", nil)
	require.Contains(t, rec.Body.String(), "bob")
	require.Contains(t, rec.Body.String(), "192.168.1.50")
	require.Contains(t, rec.Body.String(), "admin")
}

func TestPlaceholderRestoredOnSave(t *testing.T) {
	s, confPath := testServer(t, secretConf)
	handler := s.handler()

	readFile := func() string {
		byts, err := os.ReadFile(confPath)
		require.NoError(t, err)
		return string(byts)
	}

	// stream edit with the redacted source/forward URLs unchanged
	rec := doReq(handler, http.MethodPatch, "/api/paths/porch",
		`{"fields":{"source":"rtsp://<redacted>:<redacted>@192.168.1.50/stream","record":true,`+
			`"forward":[{"dest":"srt://203.0.113.9:8890?streamid=<redacted>&passphrase=<redacted>",`+
			`"whipBearerToken":"<redacted>"}]}}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	content := readFile()
	require.Contains(t, content, "rtsp://camuser:campass@192.168.1.50/stream")
	require.Contains(t, content, "passphrase=forward-secret-1")
	require.Contains(t, content, "whip-secret-token")
	require.Contains(t, content, "record: true")
	require.NotContains(t, content, placeholder)

	// a genuinely new source secret is saved as-is
	rec = doReq(handler, http.MethodPatch, "/api/paths/porch",
		`{"fields":{"source":"rtsp://newuser:newpass@192.168.1.51/stream"}}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, readFile(), "rtsp://newuser:newpass@192.168.1.51/stream")

	// portal password placeholder keeps the saved password
	rec = doReq(handler, http.MethodPatch, "/api/global",
		`{"portalPass":"<redacted>"}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, readFile(), "portalPass: portal-secret-pass")

	// ... and a new portal password replaces it
	rec = doReq(handler, http.MethodPatch, "/api/global",
		`{"portalPass":"brand-new-portal-pass"}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, readFile(), "portalPass: brand-new-portal-pass")

	// user password placeholder keeps the saved password
	rec = doReq(handler, http.MethodPatch, "/api/users/0",
		`{"user":"bob","pass":"<redacted>","permissions":[{"action":"read","path":"porch"}]}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, readFile(), "bob-secret-pass")
	require.NotContains(t, readFile(), placeholder)

	// raw round-trip: GET (redacted), tweak a non-secret line, PUT back
	rec = doReq(handler, http.MethodGet, "/api/raw", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	var raw struct {
		Content string `json:"content"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &raw))
	edited := strings.Replace(raw.Content, "logLevel: info", "logLevel: debug", 1)
	require.NotEqual(t, raw.Content, edited)
	body, err := json.Marshal(map[string]string{"content": edited})
	require.NoError(t, err)
	rec = doReq(handler, http.MethodPut, "/api/raw", string(body), "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	content = readFile()
	require.Contains(t, content, "logLevel: debug")
	for _, secret := range secretValues {
		if secret == "portal-secret-pass" || secret == "camuser" || secret == "campass" {
			continue // replaced above
		}
		require.Contains(t, content, secret, "raw save lost "+secret)
	}
	require.NotContains(t, content, placeholder)
}

func TestPlaceholderWithoutSavedSecretRejected(t *testing.T) {
	s, confPath := testServer(t, secretConf)
	handler := s.handler()

	// new stream cannot be created with placeholder credentials
	rec := doReq(handler, http.MethodPost, "/api/paths",
		`{"name":"newcam","fields":{"source":"rtsp://<redacted>:<redacted>@192.168.1.60/stream"}}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	// new user cannot be created with a placeholder password
	rec = doReq(handler, http.MethodPost, "/api/users",
		`{"user":"alice","pass":"<redacted>","permissions":[{"action":"read"}]}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusBadRequest, rec.Code, rec.Body.String())

	byts, err := os.ReadFile(confPath)
	require.NoError(t, err)
	require.Equal(t, secretConf, string(byts))
}

func TestLegacyPassRedactedAndRestored(t *testing.T) {
	legacyConf := "pathDefaults:\n  readUser: reader\n  readPass: legacy-read-pass\n" +
		"paths:\n  cam:\n    publishUser: publisher1\n    publishPass: legacy-publish-pass\n"
	s, confPath := testServer(t, legacyConf)
	handler := s.handler()

	rec := doReq(handler, http.MethodGet, "/api/config", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotContains(t, rec.Body.String(), "legacy-read-pass")
	require.NotContains(t, rec.Body.String(), "legacy-publish-pass")

	rec = doReq(handler, http.MethodPatch, "/api/path-defaults",
		`{"readPass":"<redacted>","maxReaders":2}`, "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	byts, err := os.ReadFile(confPath)
	require.NoError(t, err)
	require.Contains(t, string(byts), "legacy-read-pass")
	require.Contains(t, string(byts), "legacy-publish-pass")
	require.NotContains(t, string(byts), placeholder)
}

func TestLegacyICEServerRedactedAndRestored(t *testing.T) {
	iceConf := "webrtcICEServers:\n  - turn:iceuser:icepass:turn.example.com:3478\n" +
		"paths:\n  all_others:\n"
	s, confPath := testServer(t, iceConf)
	handler := s.handler()

	rec := doReq(handler, http.MethodGet, "/api/config", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.NotContains(t, rec.Body.String(), "iceuser")
	require.NotContains(t, rec.Body.String(), "icepass")

	rec = doReq(handler, http.MethodPatch, "/api/global",
		`{"webrtcICEServers":["turn:<redacted>:<redacted>:turn.example.com:3478"],"logLevel":"debug"}`,
		"127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	byts, err := os.ReadFile(confPath)
	require.NoError(t, err)
	require.Contains(t, string(byts), "turn:iceuser:icepass:turn.example.com:3478")
	require.NotContains(t, string(byts), placeholder)
}

func TestNoLoginWarningBanner(t *testing.T) {
	s, _ := testServer(t, "paths:\n  all_others:\n")
	handler := s.handler()

	rec := doReq(handler, http.MethodGet, "/", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `id="authBanner"`)
	require.Contains(t, rec.Body.String(), "no portal login is set")
	require.Contains(t, rec.Body.String(), "Any device on your local network")

	rec = doReq(handler, http.MethodGet, "/api/status", "", "127.0.0.1:1234", nil)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Body.String(), `"authEnabled":false`)

	// with credentials set, status reports the login so the UI hides it
	s.User = "admin"
	s.Pass = "secret"
	rec = doReq(handler, http.MethodGet, "/api/status", "", "127.0.0.1:1234",
		map[string]string{"Authorization": "Basic YWRtaW46c2VjcmV0"})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Contains(t, rec.Body.String(), `"authEnabled":true`)
}
