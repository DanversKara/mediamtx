package portal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"go.yaml.in/yaml/v3"

	"github.com/bluenviron/mediamtx/internal/conf"
)

// configFile edits the YAML configuration file in place, preserving
// comments and formatting as much as yaml.v3 allows. Every edit is
// validated with conf.Load before it replaces the original file, so an
// invalid edit never touches the file on disk. A rolling backup is kept
// at <file>.bak.
type configFile struct {
	path string
}

func (c *configFile) read() ([]byte, error) {
	if c.path == "" {
		return nil, fmt.Errorf("no configuration file: editing is disabled")
	}
	return os.ReadFile(c.path)
}

// decode returns the file decoded into generic values (for the UI).
func (c *configFile) decode() (map[string]any, error) {
	byts, err := c.read()
	if err != nil {
		return nil, err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(byts, &doc); err != nil {
		return nil, err
	}

	out := map[string]any{}
	if len(doc.Content) != 0 && doc.Content[0].Kind != 0 {
		var v any
		if err := doc.Content[0].Decode(&v); err != nil {
			return nil, err
		}
		if m, ok := v.(map[string]any); ok {
			out = m
		}
	}

	if _, ok := out["paths"]; !ok {
		out["paths"] = map[string]any{}
	}
	if _, ok := out["pathDefaults"]; !ok {
		out["pathDefaults"] = map[string]any{}
	}
	if _, ok := out["authInternalUsers"]; !ok {
		out["authInternalUsers"] = []any{}
	}

	return out, nil
}

// edit applies mutator to the root mapping of the file, validates the
// result and atomically replaces the file.
func (c *configFile) edit(mutator func(root *yaml.Node) error) error {
	byts, err := c.read()
	if err != nil {
		return err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(byts, &doc); err != nil {
		return fmt.Errorf("cannot parse configuration file: %w", err)
	}

	root, err := documentRoot(&doc)
	if err != nil {
		return err
	}

	if err := mutator(root); err != nil {
		return err
	}

	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return err
	}
	if err := enc.Close(); err != nil {
		return err
	}

	return c.saveValidated(buf.Bytes())
}

// saveRaw validates and saves a complete new file content.
func (c *configFile) saveRaw(content []byte) error {
	if c.path == "" {
		return fmt.Errorf("no configuration file: editing is disabled")
	}
	return c.saveValidated(content)
}

func (c *configFile) saveValidated(content []byte) error {
	info, err := os.Stat(c.path)
	if err != nil {
		return err
	}

	dir := filepath.Dir(c.path)
	tmp, err := os.CreateTemp(dir, ".mediamtx-portal-*.yml")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) //nolint:errcheck

	if _, err := tmp.Write(content); err != nil {
		tmp.Close() //nolint:errcheck
		return err
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		tmp.Close() //nolint:errcheck
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	// Validate before touching the real file. Note: conf.Load also applies
	// MTX_* environment overrides, exactly like a normal reload would.
	if _, _, err := conf.Load(tmpPath, nil, nil); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	orig, err := os.ReadFile(c.path)
	if err != nil {
		return err
	}
	if err := os.WriteFile(c.path+".bak", orig, 0o600); err != nil {
		return fmt.Errorf("cannot write backup file: %w", err)
	}

	return os.Rename(tmpPath, c.path)
}

func documentRoot(doc *yaml.Node) (*yaml.Node, error) {
	if len(doc.Content) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc.Kind = yaml.DocumentNode
		doc.Content = []*yaml.Node{root}
		return root, nil
	}

	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		root.Kind = yaml.MappingNode
		root.Tag = "!!map"
		root.Value = ""
		root.Content = nil
		return root, nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration file root is not a mapping")
	}
	return root, nil
}

// mapGet returns the value node for key, or nil.
func mapGet(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

func mapDelete(m *yaml.Node, key string) bool {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content = append(m.Content[:i], m.Content[i+2:]...)
			return true
		}
	}
	return false
}

// mapSet sets key to value; a nil value deletes the key.
func mapSet(m *yaml.Node, key string, value any) {
	if value == nil {
		mapDelete(m, key)
		return
	}

	node := valueToNode(value)
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			// keep comments attached to the old value
			node.HeadComment = m.Content[i+1].HeadComment
			node.LineComment = m.Content[i+1].LineComment
			node.FootComment = m.Content[i+1].FootComment
			m.Content[i+1] = node
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
		node)
}

// ensureMapping returns the mapping under key, creating it if needed.
func ensureMapping(m *yaml.Node, key string) (*yaml.Node, error) {
	existing := mapGet(m, key)
	if existing == nil {
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			node)
		return node, nil
	}
	if existing.Kind == yaml.ScalarNode && existing.Tag == "!!null" {
		existing.Kind = yaml.MappingNode
		existing.Tag = "!!map"
		existing.Value = ""
		existing.Content = nil
		return existing, nil
	}
	if existing.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("'%s' is not a mapping in the configuration file", key)
	}
	return existing, nil
}

// ensureSequence returns the sequence under key, creating it if needed.
func ensureSequence(m *yaml.Node, key string) (*yaml.Node, error) {
	existing := mapGet(m, key)
	if existing == nil {
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			node)
		return node, nil
	}
	if existing.Kind == yaml.ScalarNode && existing.Tag == "!!null" {
		existing.Kind = yaml.SequenceNode
		existing.Tag = "!!seq"
		existing.Value = ""
		existing.Content = nil
		return existing, nil
	}
	if existing.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("'%s' is not a list in the configuration file", key)
	}
	return existing, nil
}

func valueToNode(value any) *yaml.Node {
	switch v := value.(type) {
	case nil:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}
	case bool:
		if v {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"}
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"}
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: v}
	case json.Number:
		if _, err := v.Int64(); err == nil {
			return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!int", Value: v.String()}
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: v.String()}
	case float64:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!float", Value: json.Number(fmt.Sprint(v)).String()}
	case []any:
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, elem := range v {
			node.Content = append(node.Content, valueToNode(elem))
		}
		return node
	case map[string]any:
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			node.Content = append(node.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: k},
				valueToNode(v[k]))
		}
		return node
	default:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: fmt.Sprint(v)}
	}
}
