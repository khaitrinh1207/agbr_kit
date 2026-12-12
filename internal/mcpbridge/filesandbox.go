// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// FileSandbox enforces Go 1.24 os.OpenRoot upload jailing and 0600 download staging.
type FileSandbox struct {
	uploadDir      string
	downloadDir    string
	root           *os.Root
	uploadDisabled bool
	disableMessage string
}

// NewFileSandbox creates a FileSandbox rooted at uploadDir (defaulting to cwd) and downloadDir
// (defaulting to the OS user cache directory under agbr/downloads).
// Unsafe roots (/, drive roots, $HOME) disable uploads cleanly rather than failing startup.
func NewFileSandbox(uploadDir, downloadDir string) (*FileSandbox, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("resolve working directory: %w", err)
	}
	uploadDir = fileutil.ExpandHomePath(uploadDir)
	if uploadDir == "" {
		uploadDir = cwd
	}
	absUpload, err := filepath.Abs(uploadDir)
	if err != nil {
		return nil, fmt.Errorf("resolve upload dir: %w", err)
	}
	absUpload = filepath.Clean(absUpload)
	if realUpload, evalErr := filepath.EvalSymlinks(absUpload); evalErr == nil {
		absUpload = filepath.Clean(realUpload)
	}

	downloadDir = fileutil.ExpandHomePath(downloadDir)
	if downloadDir == "" {
		if cacheDir, cacheErr := os.UserCacheDir(); cacheErr == nil && strings.TrimSpace(cacheDir) != "" {
			downloadDir = filepath.Join(cacheDir, "agbr", "downloads")
		} else {
			downloadDir = filepath.Join(os.TempDir(), "agbr-downloads")
		}
	}
	absDownload, err := filepath.Abs(downloadDir)
	if err != nil {
		return nil, fmt.Errorf("resolve download dir: %w", err)
	}

	sb := &FileSandbox{
		uploadDir:   absUpload,
		downloadDir: filepath.Clean(absDownload),
	}

	if unsafe, reason := IsUnsafeUploadRoot(absUpload); unsafe {
		sb.uploadDisabled = true
		sb.disableMessage = reason
		return sb, nil
	}

	root, err := os.OpenRoot(absUpload)
	if err != nil {
		sb.uploadDisabled = true
		sb.disableMessage = fmt.Sprintf("unable to open upload root %s: %v", absUpload, err)
		return sb, nil
	}
	sb.root = root
	return sb, nil
}

// Close releases the underlying os.Root directory descriptor.
func (s *FileSandbox) Close() error {
	if s.root != nil {
		return s.root.Close()
	}
	return nil
}

// UploadDisabled reports whether uploads were disabled due to an unsafe root directory.
func (s *FileSandbox) UploadDisabled() bool {
	return s.uploadDisabled
}

// UploadDir returns the resolved upload jail root directory.
func (s *FileSandbox) UploadDir() string {
	return s.uploadDir
}

// DownloadDir returns the resolved local download staging directory.
func (s *FileSandbox) DownloadDir() string {
	return s.downloadDir
}

// IsUnsafeUploadRoot refuses /, Windows drive roots, and the user's $HOME directory.
func IsUnsafeUploadRoot(dir string) (bool, string) {
	cleaned := filepath.Clean(dir)
	if cleaned == filepath.Dir(cleaned) {
		return true, fmt.Sprintf("upload root %q is a filesystem root", cleaned)
	}
	if home, err := os.UserHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		absHome, absErr := filepath.Abs(home)
		if absErr == nil {
			if fileutil.SameCleanPath(cleaned, absHome) {
				return true, fmt.Sprintf("upload root %q is the user home directory", cleaned)
			}
			realDir, realDirErr := filepath.EvalSymlinks(cleaned)
			realHome, realHomeErr := filepath.EvalSymlinks(absHome)
			if realDirErr == nil && realHomeErr == nil && fileutil.SameCleanPath(realDir, realHome) {
				return true, fmt.Sprintf("upload root %q resolves to the user home directory", cleaned)
			}
		}
	}
	return false, ""
}

// OpenUploadFile validates path containment, secret denylist, symlink prohibition via os.Root,
// regular-file type, and 50 MiB ceiling, returning the opened descriptor, basename, and size.
func (s *FileSandbox) OpenUploadFile(rawPath string) (*os.File, string, int64, error) {
	if s.uploadDisabled || s.root == nil {
		return nil, "", 0, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeUploadDisabledUnsafeRoot,
			Message:     fmt.Sprintf("Uploads are disabled: %s", s.disableMessage),
			Remediation: "Launch agbr mcp inside a project directory or pass --upload-dir <project-dir>",
		})
	}

	relPath, err := resolveRelativeWithinRoot(s.uploadDir, rawPath)
	if err != nil {
		return nil, "", 0, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeUploadOutsideRoot,
			Message:     fmt.Sprintf("Path %q is outside upload root %q", rawPath, s.uploadDir),
			Remediation: "Place the file inside --upload-dir before calling browser_file_upload",
		})
	}

	if deniedSeg, denied := matchSecretDenylist(relPath); denied {
		return nil, "", 0, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeUploadSecretDenied,
			Message:     fmt.Sprintf("Upload blocked by secret denylist (matched %q)", deniedSeg),
			Remediation: "Never upload .env, private keys, certificates, or credential files",
		})
	}

	// Refuse both escaping and in-root symlinks so `innocent.txt -> .env` cannot bypass the denylist.
	if err := s.rejectSymlinkSegments(relPath, rawPath); err != nil {
		return nil, "", 0, err
	}

	f, openErr := s.root.Open(relPath)
	if openErr != nil {
		if isPathEscapeError(openErr) {
			return nil, "", 0, protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerSandbox,
				Code:        protocol.CodeUploadSymlinkEscape,
				Message:     fmt.Sprintf("Symlink escape blocked for %q", rawPath),
				Remediation: "Copy the target file directly into --upload-dir instead of using a symlink",
			})
		}
		return nil, "", 0, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeUploadOutsideRoot,
			Message:     fmt.Sprintf("Cannot open upload file %q inside %q: %v", rawPath, s.uploadDir, openErr),
			Remediation: "Verify the file exists inside --upload-dir",
		})
	}

	info, statErr := f.Stat()
	if statErr != nil {
		_ = f.Close()
		return nil, "", 0, fmt.Errorf("stat opened upload file: %w", statErr)
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, "", 0, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeUploadNotRegularFile,
			Message:     fmt.Sprintf("Upload target %q is not a regular file", rawPath),
			Remediation: "Upload only regular files (not directories, FIFOs, or devices)",
		})
	}
	if info.Size() > protocol.MaxUploadFileBytes {
		_ = f.Close()
		return nil, "", 0, protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeFileTooLarge,
			Message:     fmt.Sprintf("File %q (%d bytes) exceeds 50 MiB limit", rawPath, info.Size()),
			Remediation: "Upload files of 50 MiB or smaller",
		})
	}
	return f, filepath.Base(relPath), info.Size(), nil
}

func (s *FileSandbox) rejectSymlinkSegments(relPath, rawPath string) error {
	cur := ""
	for _, seg := range strings.Split(filepath.ToSlash(relPath), "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = filepath.Join(cur, seg)
		}
		info, err := s.root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			if isPathEscapeError(err) {
				return protocol.NewError(protocol.ErrorParams{
					Layer:       protocol.LayerSandbox,
					Code:        protocol.CodeUploadSymlinkEscape,
					Message:     fmt.Sprintf("Symlink escape blocked for %q", rawPath),
					Remediation: "Copy the target file directly into --upload-dir instead of using a symlink",
				})
			}
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return protocol.NewError(protocol.ErrorParams{
				Layer:       protocol.LayerSandbox,
				Code:        protocol.CodeUploadSymlinkEscape,
				Message:     fmt.Sprintf("Symlink upload blocked at %q", cur),
				Remediation: "Upload regular files directly inside --upload-dir without symlinks",
			})
		}
	}
	return nil
}

// SaveDownload writes downloaded content into DownloadDir using filepath.Base + collision suffix at mode 0600.
func (s *FileSandbox) SaveDownload(rawName string, r io.Reader) (string, error) {
	if err := os.MkdirAll(s.downloadDir, 0o700); err != nil {
		return "", fmt.Errorf("create download dir: %w", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(s.downloadDir, 0o700)
	}

	base := sanitizeDownloadFilename(rawName)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)

	var outFile *os.File
	var targetPath string
	for attempt := 0; attempt < 10000; attempt++ {
		name := base
		if attempt > 0 {
			name = fmt.Sprintf("%s-%d%s", stem, attempt, ext)
		}
		candidate := filepath.Join(s.downloadDir, name)
		f, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			outFile = f
			targetPath = candidate
			break
		}
		if !errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("create download file %s: %w", candidate, err)
		}
	}
	if outFile == nil {
		return "", fmt.Errorf("unable to allocate unique download filename for %q", base)
	}

	written, copyErr := io.Copy(outFile, io.LimitReader(r, protocol.MaxUploadFileBytes+1))
	closeErr := outFile.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(targetPath)
		return "", errors.Join(copyErr, closeErr)
	}
	if written > protocol.MaxUploadFileBytes {
		_ = os.Remove(targetPath)
		return "", protocol.NewError(protocol.ErrorParams{
			Layer:       protocol.LayerSandbox,
			Code:        protocol.CodeFileTooLarge,
			Message:     fmt.Sprintf("Downloaded file %q exceeds 50 MiB limit", base),
			Remediation: "Download files of 50 MiB or smaller",
		})
	}
	return targetPath, nil
}

func resolveRelativeWithinRoot(uploadDir, rawPath string) (string, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", errors.New("empty path")
	}
	var candidate string
	if filepath.IsAbs(trimmed) {
		cleanedAbs := filepath.Clean(trimmed)
		// Align parent directory symlinks (e.g. /tmp -> /private/tmp on macOS) without following the leaf file.
		if realParent, err := filepath.EvalSymlinks(filepath.Dir(cleanedAbs)); err == nil {
			cleanedAbs = filepath.Join(realParent, filepath.Base(cleanedAbs))
		}
		rel, err := filepath.Rel(uploadDir, cleanedAbs)
		if err != nil {
			return "", err
		}
		candidate = rel
	} else {
		candidate = filepath.Clean(trimmed)
	}
	if candidate == "." || candidate == ".." || strings.HasPrefix(candidate, ".."+string(filepath.Separator)) || filepath.IsAbs(candidate) {
		return "", errors.New("path traverses outside upload root")
	}
	return candidate, nil
}

func matchSecretDenylist(relPath string) (string, bool) {
	normalized := filepath.ToSlash(relPath)
	for _, seg := range strings.Split(normalized, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if isDeniedSecretSegment(seg) {
			return seg, true
		}
	}
	return "", false
}

func isDeniedSecretSegment(segment string) bool {
	lower := strings.ToLower(segment)
	switch {
	case strings.HasPrefix(lower, ".env"):
		return true
	case strings.HasSuffix(lower, ".key"),
		strings.HasSuffix(lower, ".pem"),
		strings.HasSuffix(lower, ".p12"),
		strings.HasSuffix(lower, ".pfx"):
		return true
	case strings.HasPrefix(lower, "id_rsa"),
		strings.HasPrefix(lower, "id_ed25519"),
		strings.HasPrefix(lower, "id_ecdsa"),
		strings.HasPrefix(lower, "id_dsa"):
		return true
	case lower == ".git",
		lower == ".ssh",
		lower == ".aws",
		lower == ".kube",
		lower == ".docker",
		lower == ".gnupg",
		lower == ".npmrc",
		lower == ".netrc",
		lower == ".agbr":
		return true
	case strings.Contains(lower, "credentials"):
		return true
	default:
		return false
	}
}

func isPathEscapeError(openErr error) bool {
	errMsg := strings.ToLower(openErr.Error())
	return strings.Contains(errMsg, "escapes from parent") || strings.Contains(errMsg, "path escapes")
}

func sanitizeDownloadFilename(raw string) string {
	unified := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	base := filepath.Base(unified)
	if base == "" || base == "." || base == ".." || base == "/" {
		return "download"
	}
	var cleaned strings.Builder
	for _, r := range base {
		switch {
		case r < 0x20 || r == 0x7f:
			cleaned.WriteByte('_')
		case strings.ContainsRune(`<>:"/\|?*`, r):
			cleaned.WriteByte('_')
		default:
			cleaned.WriteRune(r)
		}
	}
	out := strings.TrimRight(strings.TrimSpace(cleaned.String()), ". ")
	if out == "" || out == "." || out == ".." {
		return "download"
	}
	stem := out
	if dot := strings.IndexByte(out, '.'); dot >= 0 {
		stem = out[:dot]
	}
	if isWindowsReservedDeviceName(stem) {
		out = "_" + out
	}
	return out
}

func isWindowsReservedDeviceName(stem string) bool {
	switch strings.ToUpper(strings.TrimSpace(stem)) {
	case "CON", "PRN", "AUX", "NUL",
		"COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
		"LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
		return true
	default:
		return false
	}
}
