// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"errors"
	"slices"
	"strconv"
	"strings"
)

// The module has no TOML parser. This reads just enough structure (table headers, keys, strings
// and brackets) to replace one server's tables without touching anything else.

const (
	codexServersTable = "mcp_servers"
	codexServerName   = "agbr-kit"
)

type tomlScanner struct {
	quote string // the delimiter of an open multiline string
	depth int    // open arrays and inline tables
}

type tomlLine struct {
	text  string
	table []string // set when the line is a table header
	key   []string // set when the line starts a key/value pair
}

func (s *tomlScanner) next(text string) tomlLine {
	line := tomlLine{text: text}
	if s.quote == "" && s.depth == 0 {
		trimmed := strings.TrimSpace(text)
		if strings.HasPrefix(trimmed, "[") {
			line.table = tomlHeader(trimmed)
		} else if key, rest := tomlKey(trimmed); strings.HasPrefix(rest, "=") {
			line.key = key
		}
	}
	s.consume(text)
	return line
}

// consume tracks the strings and brackets that carry over to the following lines.
func (s *tomlScanner) consume(text string) {
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case s.quote != "":
			if c == '\\' && s.quote == `"""` {
				i++
			} else if strings.HasPrefix(text[i:], s.quote) {
				i += len(s.quote) - 1
				// Up to two more quotes belong to the string's content.
				for extra := 0; extra < 2 && i+1 < len(text) && text[i+1] == s.quote[0]; extra++ {
					i++
				}
				s.quote = ""
			}
		case c == '#':
			return
		case strings.HasPrefix(text[i:], `"""`), strings.HasPrefix(text[i:], `'''`):
			s.quote = text[i : i+3]
			i += 2
		case c == '"' || c == '\'':
			i = closingQuote(text, i)
		case c == '[' || c == '{':
			s.depth++
		case c == ']' || c == '}':
			s.depth--
		}
	}
}

// closingQuote returns the index of the quote that ends the string opened at start.
func closingQuote(text string, start int) int {
	for i := start + 1; i < len(text); i++ {
		if text[i] == '\\' && text[start] == '"' {
			i++
		} else if text[i] == text[start] {
			return i
		}
	}
	return len(text)
}

// tomlKey splits a possibly dotted and quoted key from the text that follows it.
func tomlKey(text string) ([]string, string) {
	var parts []string
	for {
		text = strings.TrimLeft(text, " \t")
		if text == "" {
			return nil, ""
		}
		end := 0
		if text[0] == '"' || text[0] == '\'' {
			closing := closingQuote(text, 0)
			if closing >= len(text) {
				return nil, ""
			}
			part := text[1:closing]
			// A basic string may spell the same key with escapes such as \u002D.
			if text[0] == '"' {
				if decoded, err := strconv.Unquote(text[:closing+1]); err == nil {
					part = decoded
				}
			}
			parts = append(parts, part)
			end = closing + 1
		} else {
			for end < len(text) && isBareKeyByte(text[end]) {
				end++
			}
			if end == 0 {
				return nil, ""
			}
			parts = append(parts, text[:end])
		}
		text = strings.TrimLeft(text[end:], " \t")
		if !strings.HasPrefix(text, ".") {
			return parts, text
		}
		text = text[1:]
	}
}

func isBareKeyByte(c byte) bool {
	return c == '_' || c == '-' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// tomlHeader returns the name of a [table] or [[array]] header line, or nil.
func tomlHeader(line string) []string {
	name, rest := tomlKey(strings.TrimLeft(line, "["))
	if !strings.HasPrefix(rest, "]") {
		return nil
	}
	rest = strings.TrimSpace(strings.TrimLeft(rest, "]"))
	if rest != "" && !strings.HasPrefix(rest, "#") {
		return nil
	}
	return name
}

// codexConflict reports content that would clash with the appended tables or cannot be read safely.
func codexConflict(existing string) error {
	var scanner tomlScanner
	var table []string
	for _, text := range strings.SplitAfter(existing, "\n") {
		line := scanner.next(text)
		if line.table != nil {
			table = line.table
			continue
		}
		if line.key == nil || isOwnCodexPath(table) {
			continue
		}
		full := append(slices.Clone(table), line.key...)
		if isOwnCodexPath(full) || slices.Equal(full, []string{codexServersTable}) {
			return errors.New("agbr-kit may already be defined with a dotted or inline key; edit that entry by hand")
		}
	}
	if scanner.quote != "" || scanner.depth != 0 {
		return errors.New("the file has an unclosed string or bracket")
	}
	return nil
}

func isOwnCodexPath(path []string) bool {
	return len(path) >= 2 && path[0] == codexServersTable && path[1] == codexServerName
}

func upsertCodexTOMLBlock(existing, block string) string {
	// The main and env tables are replaced wherever they are; other sub-tables hold user settings.
	main := []string{codexServersTable, codexServerName}
	env := []string{codexServersTable, codexServerName, "env"}
	var scanner tomlScanner
	var kept strings.Builder
	insertAt, replacing := -1, false
	for _, text := range strings.SplitAfter(existing, "\n") {
		if line := scanner.next(text); line.table != nil {
			replacing = slices.Equal(line.table, main) || slices.Equal(line.table, env)
			if slices.Equal(line.table, main) && insertAt < 0 {
				insertAt = kept.Len()
			}
		}
		if !replacing {
			kept.WriteString(text)
		}
	}
	if insertAt < 0 {
		trimmed := strings.TrimRight(kept.String(), "\r\n")
		if trimmed == "" {
			return block
		}
		return trimmed + "\n\n" + block
	}
	prefix := strings.TrimRight(kept.String()[:insertAt], "\r\n")
	suffix := strings.TrimLeft(kept.String()[insertAt:], "\r\n")
	var out strings.Builder
	if prefix != "" {
		out.WriteString(prefix)
		out.WriteString("\n\n")
	}
	out.WriteString(block)
	if suffix != "" {
		out.WriteString("\n")
		out.WriteString(suffix)
	}
	return out.String()
}
