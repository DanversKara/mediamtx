package portal

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/bluenviron/mediamtx/internal/conf"
)

// Secrets are never sent to the browser. Every secret-bearing value in
// the configuration is replaced with conf.RedactedCredential ("<redacted>",
// the same placeholder the Control API uses) in GET /api/config,
// GET /api/users and GET /api/raw responses. On every save path, a
// placeholder that comes back unchanged is restored to the value
// currently in the file, so editing through the portal can never
// overwrite a real secret with the placeholder. A genuinely new secret
// value is saved as-is. A placeholder with no saved value to restore
// (for example in a brand-new stream) is rejected, fail-closed.
//
// This mirrors the secret set redacted by the Control API
// (internal/core/conf_redact.go): authInternalUsers passwords,
// portalPass, hlsCDNSecret, legacy publishPass/readPass,
// srtPublishPassphrase/srtReadPassphrase, whepBearerToken,
// whipBearerToken, WebRTC ICE server usernames/passwords (both the
// webrtcICEServers2 fields and the legacy webrtcICEServers strings),
// and credentials embedded in URLs (source, forward dest,
// authHTTPAddress, authJWTJWKS, externalAuthenticationURL, SRT
// passphrase/streamid parameters). URL credentials and secret query
// parameters are redacted in any string value, which also covers
// sourceRedirect, fallback and runOn* commands.

const placeholder = conf.RedactedCredential

var (
	// scheme://user[:pass]@  (userinfo cannot contain '/' or whitespace)
	reURLUserinfo = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/@\s:]+)(?::([^/@\s]*))?@`)
	// ?passphrase=... &token=... and friends
	reSecretParam = regexp.MustCompile(`(?i)([?&](?:passphrase|streamid|password|passwd|token|secret|api_key|apikey|auth)=)([^&#\s]*)`)
	// secret field lines, for the raw-text fallback when the file does
	// not parse as YAML
	reSecretLine = regexp.MustCompile(`(?i)^(\s*-?\s*(?:pass|portalPass|publishPass|readPass|srtPublishPassphrase|srtReadPassphrase|hlsCDNSecret|whepBearerToken|whipBearerToken|password|username)\s*:\s*)\S.*$`)
)

// isSecretKey reports whether a configuration key holds a secret scalar.
func isSecretKey(key string) bool {
	lower := strings.ToLower(key)
	switch lower {
	case "pass", "username":
		return true
	}
	return strings.HasSuffix(lower, "pass") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "passphrase") ||
		strings.Contains(lower, "secret") ||
		strings.Contains(lower, "token")
}

// redactString hides URL credentials and secret query parameters in s.
func redactString(s string) string {
	s = reURLUserinfo.ReplaceAllStringFunc(s, func(m string) string {
		sub := reURLUserinfo.FindStringSubmatch(m)
		out := sub[1] + placeholder
		if strings.Contains(m[len(sub[1])+len(sub[2]):], ":") {
			out += ":" + placeholder
		}
		return out + "@"
	})
	s = reSecretParam.ReplaceAllStringFunc(s, func(m string) string {
		sub := reSecretParam.FindStringSubmatch(m)
		if sub[2] == "" {
			return m
		}
		return sub[1] + placeholder
	})
	return s
}

// redactLegacyICEServer hides user:pass in "scheme:user:pass:hostport".
func redactLegacyICEServer(s string) string {
	parts := strings.SplitN(s, ":", 4)
	if len(parts) != 4 {
		return redactString(s)
	}
	if parts[1] != "" {
		parts[1] = placeholder
	}
	if parts[2] != "" {
		parts[2] = placeholder
	}
	return strings.Join(parts, ":")
}

// redactValue returns a copy of a decoded configuration value with all
// secrets replaced by the placeholder. key is the configuration key the
// value sits under ("" for the root).
func redactValue(v any, key string) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, elem := range val {
			out[k] = redactValue(elem, k)
		}
		return out
	case []any:
		out := make([]any, len(val))
		for i, elem := range val {
			out[i] = redactValue(elem, key)
		}
		return out
	case string:
		if val == "" {
			return val
		}
		if isSecretKey(key) {
			return placeholder
		}
		if key == "webrtcICEServers" {
			return redactLegacyICEServer(val)
		}
		return redactString(val)
	default:
		return v
	}
}

var errUnrestorable = fmt.Errorf("a secret shown as %q has no saved value to restore: "+
	"enter the real value instead of the placeholder", placeholder)

// restoreString puts saved secrets back into a string that came back
// with placeholders in it.
func restoreString(newS string, oldV any) (string, error) {
	if !strings.Contains(newS, placeholder) {
		return newS, nil
	}
	oldS, _ := oldV.(string)
	if newS == placeholder {
		if oldS != "" {
			return oldS, nil
		}
		return "", errUnrestorable
	}
	if oldS != "" && redactString(oldS) == newS {
		return oldS, nil
	}
	if oldS != "" && redactLegacyICEServer(oldS) == newS {
		return oldS, nil
	}

	result := newS

	// URL userinfo placeholders take the saved user/password, in order.
	oldUserinfos := reURLUserinfo.FindAllStringSubmatch(oldS, -1)
	ui := 0
	result = reURLUserinfo.ReplaceAllStringFunc(result, func(m string) string {
		sub := reURLUserinfo.FindStringSubmatch(m)
		if sub[2] != placeholder && sub[3] != placeholder {
			return m
		}
		if ui >= len(oldUserinfos) {
			return m
		}
		old := oldUserinfos[ui]
		ui++
		user, pass := sub[2], sub[3]
		if user == placeholder {
			user = old[2]
		}
		out := sub[1] + user
		if strings.Contains(m[len(sub[1])+len(sub[2]):], ":") {
			if pass == placeholder {
				pass = old[3]
			}
			out += ":" + pass
		}
		return out + "@"
	})

	// Secret query parameters take the saved value of the same
	// parameter, in order of appearance.
	oldParams := map[string][]string{}
	for _, sub := range reSecretParam.FindAllStringSubmatch(oldS, -1) {
		name := strings.ToLower(sub[1])
		oldParams[name] = append(oldParams[name], sub[2])
	}
	result = reSecretParam.ReplaceAllStringFunc(result, func(m string) string {
		sub := reSecretParam.FindStringSubmatch(m)
		if sub[2] != placeholder {
			return m
		}
		name := strings.ToLower(sub[1])
		if len(oldParams[name]) == 0 {
			return m
		}
		value := oldParams[name][0]
		oldParams[name] = oldParams[name][1:]
		return sub[1] + value
	})

	if strings.Contains(result, placeholder) {
		return "", errUnrestorable
	}
	return result, nil
}

// matchOldItem finds the saved counterpart of a list item. Users match
// by username, forward destinations by their (redacted) dest, ICE
// servers by URL/host, everything else by position, so reordering a
// list in the raw editor does not swap secrets between entries.
func matchOldItem(key string, newItem any, oldList []any, index int) any {
	signature := func(item any) (string, bool) {
		switch key {
		case "authInternalUsers":
			if m, ok := item.(map[string]any); ok {
				user, _ := m["user"].(string)
				return "user:" + user, user != ""
			}
		case "forward":
			if m, ok := item.(map[string]any); ok {
				dest, _ := m["dest"].(string)
				return "dest:" + redactString(dest), dest != ""
			}
		case "webrtcICEServers2":
			if m, ok := item.(map[string]any); ok {
				u, _ := m["url"].(string)
				return "url:" + u, u != ""
			}
		case "webrtcICEServers":
			if s, ok := item.(string); ok {
				parts := strings.SplitN(s, ":", 4)
				if len(parts) == 4 {
					return "ice:" + parts[0] + ":" + parts[3], true
				}
			}
		}
		return "", false
	}

	if sig, ok := signature(newItem); ok {
		for _, oldItem := range oldList {
			if oldSig, ok := signature(oldItem); ok && oldSig == sig {
				return oldItem
			}
		}
		return nil
	}
	if index < len(oldList) {
		return oldList[index]
	}
	return nil
}

// restoreValue replaces placeholders in a value being saved with the
// corresponding saved values from oldV (nil when there is no saved
// counterpart, e.g. a brand-new stream or user).
func restoreValue(newV any, oldV any, key string) (any, error) {
	switch val := newV.(type) {
	case map[string]any:
		oldMap, _ := oldV.(map[string]any)
		out := make(map[string]any, len(val))
		for k, elem := range val {
			restored, err := restoreValue(elem, oldMap[k], k)
			if err != nil {
				return nil, err
			}
			out[k] = restored
		}
		return out, nil
	case []any:
		oldList, _ := oldV.([]any)
		out := make([]any, len(val))
		for i, elem := range val {
			restored, err := restoreValue(elem, matchOldItem(key, elem, oldList, i), key)
			if err != nil {
				return nil, err
			}
			out[i] = restored
		}
		return out, nil
	case string:
		return restoreString(val, oldV)
	default:
		return newV, nil
	}
}

// redactNode hides secrets in a YAML node tree, in place.
func redactNode(n *yaml.Node, key string) {
	if n == nil {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode:
		for _, child := range n.Content {
			redactNode(child, key)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			redactNode(n.Content[i+1], n.Content[i].Value)
		}
	case yaml.SequenceNode:
		for _, child := range n.Content {
			redactNode(child, key)
		}
	case yaml.ScalarNode:
		if n.Tag == "!!str" && n.Value != "" {
			if isSecretKey(key) {
				n.Value = placeholder
			} else if key == "webrtcICEServers" {
				n.Value = redactLegacyICEServer(n.Value)
			} else {
				n.Value = redactString(n.Value)
			}
			n.Style = 0
		}
	}
}

func nodeScalarField(n *yaml.Node, field string) (string, bool) {
	if n == nil || n.Kind != yaml.MappingNode {
		return "", false
	}
	if v := mapGet(n, field); v != nil && v.Kind == yaml.ScalarNode {
		return v.Value, true
	}
	return "", false
}

func matchOldNode(key string, newItem *yaml.Node, oldList []*yaml.Node, index int) *yaml.Node {
	signature := func(item *yaml.Node) (string, bool) {
		switch key {
		case "authInternalUsers":
			if user, ok := nodeScalarField(item, "user"); ok && user != "" {
				return "user:" + user, true
			}
		case "forward":
			if dest, ok := nodeScalarField(item, "dest"); ok && dest != "" {
				return "dest:" + redactString(dest), true
			}
		case "webrtcICEServers2":
			if u, ok := nodeScalarField(item, "url"); ok && u != "" {
				return "url:" + u, true
			}
		case "webrtcICEServers":
			if item != nil && item.Kind == yaml.ScalarNode {
				parts := strings.SplitN(item.Value, ":", 4)
				if len(parts) == 4 {
					return "ice:" + parts[0] + ":" + parts[3], true
				}
			}
		}
		return "", false
	}

	if sig, ok := signature(newItem); ok {
		for _, oldItem := range oldList {
			if oldSig, ok := signature(oldItem); ok && oldSig == sig {
				return oldItem
			}
		}
		return nil
	}
	if index < len(oldList) {
		return oldList[index]
	}
	return nil
}

// restoreNode replaces placeholders in a YAML node tree being saved
// with the corresponding saved values, in place.
func restoreNode(newN *yaml.Node, oldN *yaml.Node, key string) error {
	if newN == nil {
		return nil
	}
	switch newN.Kind {
	case yaml.DocumentNode:
		var oldChild *yaml.Node
		if oldN != nil && len(oldN.Content) != 0 {
			oldChild = oldN.Content[0]
		}
		for _, child := range newN.Content {
			if err := restoreNode(child, oldChild, key); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(newN.Content); i += 2 {
			k := newN.Content[i].Value
			var oldChild *yaml.Node
			if oldN != nil && oldN.Kind == yaml.MappingNode {
				oldChild = mapGet(oldN, k)
			}
			if err := restoreNode(newN.Content[i+1], oldChild, k); err != nil {
				return err
			}
		}
	case yaml.SequenceNode:
		var oldList []*yaml.Node
		if oldN != nil && oldN.Kind == yaml.SequenceNode {
			oldList = oldN.Content
		}
		for i, child := range newN.Content {
			if err := restoreNode(child, matchOldNode(key, child, oldList, i), key); err != nil {
				return err
			}
		}
	case yaml.ScalarNode:
		if newN.Tag == "!!str" && strings.Contains(newN.Value, placeholder) {
			var oldV any
			if oldN != nil && oldN.Kind == yaml.ScalarNode {
				oldV = oldN.Value
			}
			restored, err := restoreString(newN.Value, oldV)
			if err != nil {
				return err
			}
			newN.Value = restored
			newN.Style = 0
		}
	}
	return nil
}

func encodeYAML(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decodeRedacted is decode with all secrets replaced by the placeholder.
func (c *configFile) decodeRedacted() (map[string]any, error) {
	cfg, err := c.decode()
	if err != nil {
		return nil, err
	}
	return redactValue(cfg, "").(map[string]any), nil
}

// rawRedacted returns the file content with all secrets replaced by the
// placeholder. Comments are preserved. If the file does not parse as
// YAML (the raw editor is where that gets fixed), fall back to textual
// redaction so it stays viewable without leaking secrets.
func (c *configFile) rawRedacted() (string, error) {
	byts, err := c.read()
	if err != nil {
		return "", err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(byts, &doc); err != nil {
		return redactRawText(string(byts)), nil
	}
	redactNode(&doc, "")
	out, err := encodeYAML(&doc)
	if err != nil {
		return "", err
	}
	return string(out), nil
}

func redactRawText(content string) string {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if m := reSecretLine.FindStringSubmatch(line); m != nil {
			lines[i] = m[1] + placeholder
		} else {
			lines[i] = redactString(line)
		}
	}
	return strings.Join(lines, "\n")
}

// saveRawRestored restores placeholders in raw content being saved from
// the file currently on disk, then validates and saves as saveRaw does.
func (c *configFile) saveRawRestored(content []byte) error {
	if c.path == "" {
		return fmt.Errorf("no configuration file: editing is disabled")
	}
	if !bytes.Contains(content, []byte(placeholder)) {
		return c.saveValidated(content)
	}

	var newDoc yaml.Node
	if err := yaml.Unmarshal(content, &newDoc); err != nil {
		// Let validation produce the parse error; nothing is saved.
		return c.saveValidated(content)
	}

	orig, err := c.read()
	if err != nil {
		return err
	}
	var oldDoc yaml.Node
	if err := yaml.Unmarshal(orig, &oldDoc); err != nil {
		return errUnrestorable
	}

	if err := restoreNode(&newDoc, &oldDoc, ""); err != nil {
		return err
	}
	out, err := encodeYAML(&newDoc)
	if err != nil {
		return err
	}
	return c.saveValidated(out)
}
