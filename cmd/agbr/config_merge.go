// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
)

// orderedObject edits a JSON object without reordering it or reformatting its values: some
// agents give key order a meaning, and large numbers must survive.
type orderedObject struct {
	keys   []string
	values map[string]json.RawMessage
}

func newOrderedObject() *orderedObject {
	return &orderedObject{values: map[string]json.RawMessage{}}
}

// UnmarshalJSON is only reached through json.Unmarshal, which has validated the whole input.
func (o *orderedObject) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return errors.New("not a JSON object")
	}
	*o = *newOrderedObject()
	for dec.More() {
		token, err := dec.Token()
		if err != nil {
			return err
		}
		key, ok := token.(string)
		if !ok {
			return errors.New("not a JSON object")
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return err
		}
		o.set(key, value)
	}
	return nil
}

func (o *orderedObject) MarshalJSON() ([]byte, error) {
	var out bytes.Buffer
	out.WriteByte('{')
	for i, key := range o.keys {
		name, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			out.WriteByte(',')
		}
		out.Write(name)
		out.WriteByte(':')
		out.Write(o.values[key])
	}
	out.WriteByte('}')
	return out.Bytes(), nil
}

func (o *orderedObject) set(key string, value json.RawMessage) {
	if _, ok := o.values[key]; !ok {
		o.keys = append(o.keys, key)
	}
	o.values[key] = value
}

func (o *orderedObject) delete(key string) {
	delete(o.values, key)
	o.keys = slices.DeleteFunc(o.keys, func(k string) bool { return k == key })
}

// child returns the object under key, or an empty one when the key is absent.
func (o *orderedObject) child(key string) (*orderedObject, error) {
	raw, ok := o.values[key]
	if !ok {
		return newOrderedObject(), nil
	}
	nested := newOrderedObject()
	if err := json.Unmarshal(raw, nested); err != nil || string(bytes.TrimSpace(raw)) == "null" {
		return nil, fmt.Errorf("%q is not a JSON object", key)
	}
	return nested, nil
}

func (o *orderedObject) setObject(key string, value *orderedObject) error {
	raw, err := value.MarshalJSON()
	if err != nil {
		return err
	}
	o.set(key, raw)
	return nil
}

// mergeJSONConfig returns existing with the snippet's agbr-kit entry merged in.
func mergeJSONConfig(existing []byte, snippet string) ([]byte, error) {
	root := newOrderedObject()
	if len(bytes.TrimSpace(existing)) > 0 {
		if string(bytes.TrimSpace(existing)) == "null" {
			return nil, errors.New("not a JSON object")
		}
		if err := json.Unmarshal(existing, root); err != nil {
			return nil, err
		}
	}
	incoming := newOrderedObject()
	if err := json.Unmarshal([]byte(snippet), incoming); err != nil {
		return nil, err
	}
	for _, topKey := range incoming.keys {
		if err := mergeServers(root, incoming, topKey); err != nil {
			return nil, err
		}
	}
	compact, err := root.MarshalJSON()
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if err := json.Indent(&out, compact, "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func mergeServers(root, incoming *orderedObject, topKey string) error {
	added, err := incoming.child(topKey)
	if err != nil {
		return err
	}
	dest, err := root.child(topKey)
	if err != nil {
		return err
	}
	for _, name := range added.keys {
		// OpenCode 2 nests its servers; drop the 1.x entry left beside them.
		if topKey == "mcp" && name == "servers" {
			servers, err := dest.child(name)
			if err != nil {
				return err
			}
			nested, err := added.child(name)
			if err != nil {
				return err
			}
			for _, server := range nested.keys {
				servers.set(server, nested.values[server])
			}
			if err := dest.setObject(name, servers); err != nil {
				return err
			}
			dest.delete("agbr-kit")
			continue
		}
		dest.set(name, added.values[name])
	}
	return root.setObject(topKey, dest)
}

// mergedConfig returns the content path would have after adding the snippet. Only a missing file
// counts as empty.
func mergedConfig(clientKind, path, snippet string) ([]byte, error) {
	existing, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if clientKind == "codex" {
		if err := codexConflict(string(existing)); err != nil {
			return nil, fmt.Errorf("parse existing %s: %w", path, err)
		}
		return []byte(upsertCodexTOMLBlock(string(existing), strings.TrimRight(snippet, "\n")+"\n")), nil
	}
	merged, err := mergeJSONConfig(existing, snippet)
	if err != nil {
		return nil, fmt.Errorf("parse existing %s: %w", path, err)
	}
	return merged, nil
}

func writeMergedConfig(clientKind, path, snippet string) error {
	// Write through a symlink, so a dotfiles checkout keeps being the source.
	resolved, err := writeDestination(path)
	if err != nil {
		return err
	}
	data, err := mergedConfig(clientKind, resolved, snippet)
	if err != nil {
		return err
	}
	writeOpts := fileutil.AtomicWriteOptions{Perm: 0o600, DirPerm: 0o700, ChownUID: -1, ChownGID: -1}
	return fileutil.WriteAtomic(resolved, data, writeOpts)
}

// writeDestination is the file a write to path would change. A relative path inside the working
// directory must stay there: a cloned repository could link it to any file of the person running
// agbr. An absolute path is the user's own choice.
func writeDestination(path string) (string, error) {
	resolved, err := resolveWritePath(path)
	if err != nil {
		return "", err
	}
	if filepath.IsLocal(path) {
		if err := insideWorkingDir(path); err != nil {
			return "", err
		}
	}
	return resolved, nil
}

// resolveWritePath follows symlinks, parent directories included, to the file a write would change.
func resolveWritePath(path string) (string, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err == nil {
		return resolved, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if info, statErr := os.Lstat(path); statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%s is a symlink to a missing file", path)
	}
	parent := filepath.Dir(path)
	if parent == path {
		return path, nil
	}
	dir, err := resolveWritePath(parent)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, filepath.Base(path)), nil
}

// resolveAbsolutePath is resolveWritePath for comparing two files.
func resolveAbsolutePath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return resolveWritePath(abs)
}

// insideWorkingDir rejects a file that a link leads out of the working directory.
func insideWorkingDir(path string) error {
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	root, err := resolveAbsolutePath(cwd)
	if err != nil {
		return err
	}
	target, err := resolveAbsolutePath(path)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("%s resolves to %s, outside this project", path, target)
	}
	return nil
}
