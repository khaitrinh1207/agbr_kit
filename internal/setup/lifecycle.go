// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/fileutil"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// LifecycleOptions configures common server lifecycle commands.
type LifecycleOptions struct {
	StateDir string
	Stdout   io.Writer
	Stderr   io.Writer
}

// DestroyOptions configures agbr destroy.
type DestroyOptions struct {
	LifecycleOptions
	Purge bool
}

// LogsOptions controls docker compose logs output.
type LogsOptions struct {
	LifecycleOptions
	Service string
	Follow  bool
	Tail    int
}

// UpgradeOptions controls agbr upgrade.
type UpgradeOptions struct {
	LifecycleOptions
	Version string
}

// KeysCreateOptions configures agbr keys create.
type KeysCreateOptions struct {
	StateDir    string
	ClientID    string
	Label       string
	ExpiresAt   *time.Time
	Scopes      *auth.KeyScopes
	PrintConfig bool
	JSON        bool
	Stdout      io.Writer
	Stderr      io.Writer
}

// KeysRotateOptions configures agbr keys rotate.
type KeysRotateOptions struct {
	LifecycleOptions
	GracePeriod time.Duration
	ExpiresAt   *time.Time
	JSON        bool
}

// StatusResult summarizes agbr status for human or --json output.
type StatusResult struct {
	StateDir   string                   `json:"stateDir"`
	Port       int                      `json:"port"`
	StatusCode int                      `json:"statusCode"`
	Healthy    bool                     `json:"healthy"`
	Health     *protocol.HealthResponse `json:"health,omitempty"`
	Error      string                   `json:"error,omitempty"`
}

type stateDirAccessMode int

const (
	accessReadCompose stateDirAccessMode = iota
	accessWriteState
	accessPurgeState
	accessKeysRead
	accessKeysWrite
	accessKeysCreate
)

type stateDirAccessStatus int

const (
	stateDirAccessible stateDirAccessStatus = iota
	stateDirInaccessible
	stateDirIncomplete
)

type stateDirResolveRequest struct {
	Explicit string
	Mode     stateDirAccessMode
	Stderr   io.Writer
}

type revertHint struct {
	StateDir     string
	PriorGateway string
	PriorBrowser string
}

// Start brings up the configured two-container agbr-kit stack and verifies health.
func Start(ctx context.Context, opts LifecycleOptions) error {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	opts.StateDir = dir
	if err := runCompose(ctx, opts, "up", "-d"); err != nil {
		return err
	}
	return WaitForHealth(ctx, readEnvPort(dir), HealthPollTimeout)
}

// Stop brings down containers while preserving <stateDir>/keys/keys.json and configuration.
func Stop(ctx context.Context, opts LifecycleOptions) error {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	opts.StateDir = dir
	return runCompose(ctx, opts, "down")
}

// Restart recreates/restarts agbr-kit containers via docker compose up -d --force-recreate (so .env edits take effect) and verifies health.
func Restart(ctx context.Context, opts LifecycleOptions) error {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	opts.StateDir = dir
	if err := runCompose(ctx, opts, "up", "-d", "--force-recreate"); err != nil {
		return err
	}
	return WaitForHealth(ctx, readEnvPort(dir), HealthPollTimeout)
}

// Status prints docker compose service state and live GET /health telemetry.
func Status(ctx context.Context, opts LifecycleOptions) error {
	_, err := StatusWithOptions(ctx, opts, false)
	return err
}

// StatusWithOptions fetches live /health telemetry and renders human text or compact JSON.
func StatusWithOptions(ctx context.Context, opts LifecycleOptions, asJSON bool) (*StatusResult, error) {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return nil, err
	}
	opts.StateDir = dir
	opts.Stdout = stdout
	opts.Stderr = stderr
	if !asJSON {
		if err := runCompose(ctx, opts, "ps"); err != nil {
			fmt.Fprintf(stderr, "[status] warning: docker compose ps failed: %v\n", err)
		}
	}

	port := readEnvPort(dir)
	res := &StatusResult{StateDir: dir, Port: port}
	client := newLoopbackHTTPClient(3 * time.Second)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/health", port), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		res.Error = fmt.Sprintf("gateway health unreachable on 127.0.0.1:%d: %v", port, err)
		if asJSON {
			enc, _ := json.MarshalIndent(res, "", "  ")
			fmt.Fprintf(stdout, "%s\n", string(enc))
		}
		return res, fmt.Errorf("%s", res.Error)
	}
	defer resp.Body.Close()

	res.StatusCode = resp.StatusCode
	var health protocol.HealthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&health); err != nil {
		return res, fmt.Errorf("decode /health response: %w", err)
	}
	res.Health = &health
	res.Healthy = resp.StatusCode == http.StatusOK && health.RendererReady()
	if asJSON {
		enc, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return res, fmt.Errorf("encode status JSON: %w", err)
		}
		fmt.Fprintf(stdout, "%s\n", string(enc))
	} else {
		enc, err := json.MarshalIndent(health, "", "  ")
		if err != nil {
			return res, fmt.Errorf("encode /health summary: %w", err)
		}
		fmt.Fprintf(stdout, "\nHealth (%d):\n%s\n", resp.StatusCode, string(enc))
	}
	if !res.Healthy {
		if health.BrowserReadiness == nil {
			return res, fmt.Errorf("gateway returned HTTP %d; renderer readiness not tested", resp.StatusCode)
		}
		return res, fmt.Errorf("gateway returned HTTP %d; renderer readiness: %s (%s)", resp.StatusCode, health.BrowserReadiness.State, health.BrowserReadiness.Reason)
	}
	return res, nil
}

// Logs streams container logs from the agbr-kit Compose project.
func Logs(ctx context.Context, opts LogsOptions) error {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessReadCompose,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	opts.StateDir = dir
	args := []string{"logs"}
	if opts.Follow {
		args = append(args, "-f")
	}
	if opts.Tail > 0 {
		args = append(args, "--tail", strconv.Itoa(opts.Tail))
	}
	if svc := strings.TrimSpace(opts.Service); svc != "" {
		args = append(args, svc)
	}
	return runCompose(ctx, opts.LifecycleOptions, args...)
}

// Upgrade prints current image references, refreshes compose/seccomp templates, pulls updated images,
// recreates containers, polls /health for 60 s, and automatically rolls back .env/templates/containers on failure.
func Upgrade(ctx context.Context, opts UpgradeOptions) error {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessWriteState,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	lcOpts := LifecycleOptions{StateDir: dir, Stdout: stdout, Stderr: stderr}

	envPath := filepath.Join(dir, ".env")
	composePath := filepath.Join(dir, "docker-compose.yml")
	seccompPath := filepath.Join(dir, "chrome-seccomp.json")
	origEnvBytes, origEnvErr := os.ReadFile(envPath)
	origComposeBytes, origComposeErr := os.ReadFile(composePath)
	origSeccompBytes, origSeccompErr := os.ReadFile(seccompPath)
	envMap := readEnvFile(envPath)

	priorGW := inspectRunningDigest(ctx, "agbr-gateway", envMap["AGBR_GATEWAY_IMAGE"], GatewayImageRef(""))
	priorBR := inspectRunningDigest(ctx, "agbr-browser", envMap["AGBR_BROWSER_IMAGE"], BrowserImageRef(""))
	hint := revertHint{StateDir: dir, PriorGateway: priorGW, PriorBrowser: priorBR}

	fmt.Fprintf(stdout, "[upgrade] Prior images:\n  AGBR_GATEWAY_IMAGE=%s\n  AGBR_BROWSER_IMAGE=%s\n", priorGW, priorBR)

	nextGW := GatewayImageRef(opts.Version)
	nextBR := BrowserImageRef(opts.Version)
	if strings.TrimSpace(opts.Version) == "" && nextGW == priorGW && nextBR == priorBR {
		fmt.Fprintf(stderr, "[upgrade] warning: target images match the currently running digests (%s); update the `agbr` CLI first or pass `--version <tag>` to change image versions.\n", nextGW)
	}

	restoreFiles := func() {
		if origEnvErr == nil {
			_ = fileutil.WriteAtomic(envPath, origEnvBytes, fileutil.AtomicWriteOptions{Perm: 0o600, ChownUID: -1, ChownGID: -1})
		}
		if origComposeErr == nil {
			_ = fileutil.WriteAtomic(composePath, origComposeBytes, fileutil.AtomicWriteOptions{Perm: 0o644, ChownUID: -1, ChownGID: -1})
		}
		if origSeccompErr == nil {
			_ = fileutil.WriteAtomic(seccompPath, origSeccompBytes, fileutil.AtomicWriteOptions{Perm: 0o644, ChownUID: -1, ChownGID: -1})
		}
	}
	rollbackStack := func() {
		restoreFiles()
		rbCtx, rbCancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer rbCancel()
		fmt.Fprintln(stderr, "[upgrade] Restored prior .env and Compose templates; attempting automatic rollback (`docker compose up -d`)...")
		if rbErr := runCompose(rbCtx, lcOpts, "up", "-d"); rbErr != nil {
			fmt.Fprintf(stderr, "[upgrade] Automatic rollback failed: %v\n", rbErr)
			printRevertHint(stderr, hint)
			return
		}
		fmt.Fprintln(stderr, "[upgrade] Automatic rollback completed.")
	}

	if err := renderComposeAndSeccomp(dir, nextGW, nextBR); err != nil {
		restoreFiles()
		return fmt.Errorf("refresh compose templates: %w", err)
	}
	if err := updateEnvImages(envPath, nextGW, nextBR); err != nil {
		restoreFiles()
		return fmt.Errorf("update .env images: %w", err)
	}

	if err := runCompose(ctx, lcOpts, "pull"); err != nil {
		restoreFiles()
		printRevertHint(stderr, hint)
		return fmt.Errorf("docker compose pull: %w", err)
	}
	if err := runCompose(ctx, lcOpts, "up", "-d"); err != nil {
		rollbackStack()
		return fmt.Errorf("docker compose up -d: %w", err)
	}

	port := readEnvPort(dir)
	if err := WaitForHealth(ctx, port, HealthPollTimeout); err != nil {
		rollbackStack()
		return fmt.Errorf("upgrade health check failed: %w", err)
	}
	fmt.Fprintf(stdout, "[upgrade] agbr-kit upgraded and healthy on 127.0.0.1:%d\n", port)
	return nil
}

func inspectRunningDigest(ctx context.Context, containerName, envImage, defaultImage string) string {
	out, err := defaultDocker.output(ctx, "inspect", "--format", "{{.Image}}", containerName)
	if err == nil {
		if imgID := strings.TrimSpace(string(out)); imgID != "" {
			repoOut, rErr := defaultDocker.output(ctx, "inspect", "--format", "{{index .RepoDigests 0}}", imgID)
			if rErr == nil {
				if digestRef := strings.TrimSpace(string(repoOut)); digestRef != "" {
					return digestRef
				}
			}
		}
	}
	if envImage != "" {
		return envImage
	}
	return defaultImage
}

func printRevertHint(errOut io.Writer, hint revertHint) {
	fmt.Fprintf(errOut, "\n[upgrade] Manual revert command:\n")
	fmt.Fprintf(errOut, "  cd %s && AGBR_GATEWAY_IMAGE=%s AGBR_BROWSER_IMAGE=%s docker compose up -d\n", formatShellPath(hint.StateDir), hint.PriorGateway, hint.PriorBrowser)
}

// Destroy stops containers and removes Docker volumes; when Purge is true, deletes StateDir too.
func Destroy(ctx context.Context, opts DestroyOptions) error {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	mode := accessReadCompose
	if opts.Purge {
		mode = accessPurgeState
	}
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     mode,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	if opts.Purge {
		if err := validatePurgeDir(dir); err != nil {
			return err
		}
	}
	lcOpts := LifecycleOptions{StateDir: dir, Stdout: stdout, Stderr: stderr}
	if _, statErr := os.Stat(filepath.Join(dir, "docker-compose.yml")); statErr == nil {
		if err := runCompose(ctx, lcOpts, "down", "-v"); err != nil {
			return err
		}
	}
	if opts.Purge {
		if err := os.RemoveAll(dir); err != nil {
			return fmt.Errorf("purge state dir %s: %w", dir, err)
		}
		fmt.Fprintf(stdout, "[destroy] Removed state directory %s\n", dir)
	}
	return nil
}

// KeysCreate adds a new connect key to <stateDir>/keys/keys.json and prints the raw token once.
func KeysCreate(ctx context.Context, opts KeysCreateOptions) (string, auth.KeyRecord, error) {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessKeysCreate,
		Stderr:   stderr,
	})
	if err != nil {
		return "", auth.KeyRecord{}, err
	}
	keysFile := KeysPath(dir)
	if err := ensureKeysDirOwnership(filepath.Dir(keysFile)); err != nil {
		return "", auth.KeyRecord{}, err
	}
	rawKey, rec, err := auth.AddOwned(keysFile, auth.AddKeyOptions{
		ClientID:  opts.ClientID,
		Label:     opts.Label,
		Owner:     keystoreOwner(),
		ExpiresAt: opts.ExpiresAt,
		Scopes:    opts.Scopes,
	})
	if err != nil {
		return "", auth.KeyRecord{}, err
	}
	if opts.Stdout != nil {
		if opts.JSON {
			out := struct {
				Kid        string          `json:"kid"`
				ClientID   string          `json:"clientId"`
				Label      string          `json:"label"`
				CreatedAt  string          `json:"createdAt"`
				ExpiresAt  *string         `json:"expiresAt,omitempty"`
				Scopes     *auth.KeyScopes `json:"scopes,omitempty"`
				ConnectKey string          `json:"connectKey"`
			}{
				Kid:        rec.Kid,
				ClientID:   rec.ClientID,
				Label:      rec.Label,
				CreatedAt:  rec.CreatedAt,
				ExpiresAt:  rec.ExpiresAt,
				Scopes:     rec.Scopes,
				ConnectKey: rawKey,
			}
			enc, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintf(opts.Stdout, "%s\n", string(enc))
		} else {
			extra := formatKeyExtraMeta(rec)
			fmt.Fprintf(opts.Stdout, "Created key kid=%s clientId=%s label=%q%s\n%s\n", rec.Kid, rec.ClientID, rec.Label, extra, rawKey)
			if opts.PrintConfig {
				fmt.Fprintf(opts.Stdout, "\n%s", formatNPXMCPConfigSnippet(readEnvPort(dir), rawKey))
			}
		}
	}
	return rawKey, rec, nil
}

// KeysList prints metadata for all keys in <stateDir>/keys/keys.json (even when 0 active keys remain).
func KeysList(ctx context.Context, opts LifecycleOptions) ([]auth.KeyRecord, error) {
	return KeysListWithOptions(ctx, opts, false)
}

// KeysListWithOptions prints metadata for all keys as tabular text or redacted JSON (never emitting sha256 hashes).
func KeysListWithOptions(ctx context.Context, opts LifecycleOptions, asJSON bool) ([]auth.KeyRecord, error) {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessKeysRead,
		Stderr:   stderr,
	})
	if err != nil {
		return nil, err
	}
	records, err := auth.ReadKeystoreRecords(KeysPath(dir))
	if err != nil {
		return nil, err
	}
	if opts.Stdout != nil {
		if asJSON {
			type keyMeta struct {
				Kid        string          `json:"kid"`
				ClientID   string          `json:"clientId"`
				Label      string          `json:"label"`
				CreatedAt  string          `json:"createdAt"`
				RevokedAt  *string         `json:"revokedAt,omitempty"`
				ExpiresAt  *string         `json:"expiresAt,omitempty"`
				GraceUntil *string         `json:"graceUntil,omitempty"`
				Scopes     *auth.KeyScopes `json:"scopes,omitempty"`
				Status     string          `json:"status"`
			}
			out := make([]keyMeta, 0, len(records))
			for _, r := range records {
				out = append(out, keyMeta{
					Kid:        r.Kid,
					ClientID:   r.ClientID,
					Label:      r.Label,
					CreatedAt:  r.CreatedAt,
					RevokedAt:  r.RevokedAt,
					ExpiresAt:  r.ExpiresAt,
					GraceUntil: r.GraceUntil,
					Scopes:     r.Scopes,
					Status:     describeKeyStatus(r),
				})
			}
			enc, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintf(opts.Stdout, "%s\n", string(enc))
		} else {
			for _, r := range records {
				fmt.Fprintf(opts.Stdout, "%s\tclient=%s\tlabel=%q\tcreated=%s\tstatus=%s%s\n",
					r.Kid, r.ClientID, r.Label, r.CreatedAt, describeKeyStatus(r), formatKeyExtraMeta(r))
			}
		}
	}
	return records, nil
}

// KeysRotate replaces kid with a new key keeping clientId and immediately revokes kid.
func KeysRotate(ctx context.Context, opts LifecycleOptions, kid string) (string, auth.KeyRecord, error) {
	return KeysRotateWithOptions(ctx, KeysRotateOptions{LifecycleOptions: opts}, kid)
}

// KeysRotateWithOptions replaces kid with optional grace period and expiration.
func KeysRotateWithOptions(ctx context.Context, opts KeysRotateOptions, kid string) (string, auth.KeyRecord, error) {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessKeysWrite,
		Stderr:   stderr,
	})
	if err != nil {
		return "", auth.KeyRecord{}, err
	}
	rawKey, rec, err := auth.RotateWithOptions(KeysPath(dir), kid, auth.RotateKeyOptions{
		Owner:       keystoreOwner(),
		GracePeriod: opts.GracePeriod,
		ExpiresAt:   opts.ExpiresAt,
	})
	if err != nil {
		return "", auth.KeyRecord{}, err
	}
	if opts.Stdout != nil {
		if opts.JSON {
			out := struct {
				OldKid      string          `json:"oldKid"`
				Kid         string          `json:"kid"`
				ClientID    string          `json:"clientId"`
				Label       string          `json:"label"`
				GracePeriod string          `json:"gracePeriod,omitempty"`
				ExpiresAt   *string         `json:"expiresAt,omitempty"`
				Scopes      *auth.KeyScopes `json:"scopes,omitempty"`
				ConnectKey  string          `json:"connectKey"`
			}{
				OldKid:     kid,
				Kid:        rec.Kid,
				ClientID:   rec.ClientID,
				Label:      rec.Label,
				ExpiresAt:  rec.ExpiresAt,
				Scopes:     rec.Scopes,
				ConnectKey: rawKey,
			}
			if opts.GracePeriod > 0 {
				out.GracePeriod = opts.GracePeriod.String()
			}
			enc, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintf(opts.Stdout, "%s\n", string(enc))
		} else {
			graceNote := ""
			if opts.GracePeriod > 0 {
				graceNote = fmt.Sprintf(" (old key grace=%s)", opts.GracePeriod)
			}
			fmt.Fprintf(opts.Stdout, "Rotated old kid=%s -> new kid=%s clientId=%s%s\n%s\n", kid, rec.Kid, rec.ClientID, graceNote, rawKey)
		}
	}
	return rawKey, rec, nil
}

func describeKeyStatus(r auth.KeyRecord) string {
	if r.RevokedAt != nil {
		return "revoked(" + *r.RevokedAt + ")"
	}
	now := time.Now().UTC()
	if r.GraceUntil != nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(*r.GraceUntil)); err == nil {
			if now.After(t) {
				return "grace-expired(" + *r.GraceUntil + ")"
			}
			return "grace(" + *r.GraceUntil + ")"
		}
	}
	if r.ExpiresAt != nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(*r.ExpiresAt)); err == nil && now.After(t) {
			return "expired(" + *r.ExpiresAt + ")"
		}
	}
	return "active"
}

func formatKeyExtraMeta(r auth.KeyRecord) string {
	var parts []string
	if r.ExpiresAt != nil && strings.TrimSpace(*r.ExpiresAt) != "" {
		parts = append(parts, "expires="+*r.ExpiresAt)
	}
	if r.Scopes != nil {
		var sc []string
		if !r.DirectHTTPAllowed() {
			sc = append(sc, "no-direct-http")
		}
		if !r.ModeBAllowed() {
			sc = append(sc, "no-mode-b")
		}
		if !r.LocalPortsAllowed() {
			sc = append(sc, "no-local-ports")
		}
		if len(r.Scopes.AllowedModes) > 0 {
			sc = append(sc, "modes="+strings.Join(r.Scopes.AllowedModes, ","))
		}
		if r.Scopes.MaxTunnels > 0 {
			sc = append(sc, fmt.Sprintf("maxTunnels=%d", r.Scopes.MaxTunnels))
		}
		if r.Scopes.MaxDirectSessions > 0 {
			sc = append(sc, fmt.Sprintf("maxDirect=%d", r.Scopes.MaxDirectSessions))
		}
		if len(sc) > 0 {
			parts = append(parts, "scopes=["+strings.Join(sc, ";")+"]")
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "\t" + strings.Join(parts, "\t")
}

// KeysRevoke marks kid revoked atomically; agbr-gateway reloads within 2 s and closes active tunnels.
func KeysRevoke(ctx context.Context, opts LifecycleOptions, kid string) error {
	_, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, err := resolveExistingStateDir(ctx, stateDirResolveRequest{
		Explicit: opts.StateDir,
		Mode:     accessKeysWrite,
		Stderr:   stderr,
	})
	if err != nil {
		return err
	}
	if err := auth.RevokeOwned(KeysPath(dir), kid, keystoreOwner()); err != nil {
		return err
	}
	if opts.Stdout != nil {
		fmt.Fprintf(opts.Stdout, "Revoked key kid=%s (agbr-gateway will disconnect active tunnels within 2s)\n", kid)
	}
	return nil
}

func defaultWriters(stdout, stderr io.Writer) (io.Writer, io.Writer) {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	return stdout, stderr
}

func normalizeStateDirPath(raw string) (string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(raw))
	abs, err := filepath.Abs(cleaned)
	if err != nil {
		return cleaned, nil
	}
	return filepath.Clean(abs), nil
}

func resolveStateDir(explicit string) (string, error) {
	if s := strings.TrimSpace(explicit); s != "" {
		return normalizeStateDirPath(s)
	}
	return DefaultStateDir()
}

func resolveExistingStateDir(ctx context.Context, req stateDirResolveRequest) (string, error) {
	if s := strings.TrimSpace(req.Explicit); s != "" {
		return normalizeStateDirPath(s)
	}
	if envDir := strings.TrimSpace(os.Getenv("AGBR_STATE_DIR")); envDir != "" {
		return normalizeStateDirPath(envDir)
	}

	defaultDir, err := defaultHomeOrRootStateDir()
	if err != nil {
		return "", err
	}

	hasCompose := pathExists(filepath.Join(defaultDir, "docker-compose.yml"))
	hasKeys := pathExists(KeysPath(defaultDir))
	if hasCompose || hasKeys {
		if (req.Mode == accessReadCompose || req.Mode == accessWriteState) && !hasCompose {
			return "", fmt.Errorf("agbr-kit is not set up yet in %s (missing docker-compose.yml); run `agbr setup -a` first", defaultDir)
		}
		return defaultDir, nil
	}

	discoveredDir := discoverExistingStackDir(ctx)
	if discoveredDir != "" {
		if checkIsRoot() {
			if ownerUID, ok := lookupFileOwnerUID(discoveredDir); ok && ownerUID != 0 {
				return "", fmt.Errorf(
					"found non-root agbr-kit stack at %s (owned by UID %d); re-run without `sudo`, or pass `--state-dir %s` explicitly",
					discoveredDir,
					ownerUID,
					formatShellPath(discoveredDir),
				)
			}
		}
		switch checkStateDirAccess(discoveredDir, req.Mode) {
		case stateDirAccessible:
			if req.Mode == accessPurgeState {
				return "", fmt.Errorf(
					"refusing to --purge auto-discovered directory %s; run `agbr destroy` without --purge to stop containers, or pass `agbr destroy --state-dir %s --purge` explicitly to confirm deletion",
					discoveredDir,
					formatShellPath(discoveredDir),
				)
			}
			if req.Stderr != nil {
				fmt.Fprintf(req.Stderr, "[agbr] using stack at %s\n", discoveredDir)
			}
			return discoveredDir, nil
		case stateDirIncomplete:
			return "", incompleteDiscoveredStateDirError(discoveredDir, req.Mode)
		default:
			return "", legacyRootInstallError(discoveredDir, defaultDir)
		}
	}

	if req.Mode == accessKeysCreate {
		return defaultDir, nil
	}
	return "", fmt.Errorf("agbr-kit is not set up yet (checked %s); run `agbr setup -a` first", defaultDir)
}

func incompleteDiscoveredStateDirError(discoveredDir string, mode stateDirAccessMode) error {
	if mode == accessKeysRead || mode == accessKeysWrite || mode == accessKeysCreate {
		return fmt.Errorf(
			"found active agbr-gateway container referencing %s, but keys/keys.json was not found there; pass `--state-dir <dir>` to target a specific state directory",
			discoveredDir,
		)
	}
	return fmt.Errorf(
		"found active agbr-gateway container referencing %s, but docker-compose.yml was not found there; pass `--state-dir <dir>` or remove the stale container with `docker rm -f agbr-gateway agbr-browser`",
		discoveredDir,
	)
}

func discoverExistingStackDir(ctx context.Context) string {
	discoverCtx, cancel := context.WithTimeout(ctx, stateDirDiscoverTimeout)
	defer cancel()
	if dir, err := defaultDocker.inspectComposeWorkingDir(discoverCtx, "agbr-gateway"); err == nil && dir != "" {
		return dir
	}
	if !checkIsRoot() {
		if pathExistsOrPermissionDenied(filepath.Join(legacyRootStateDir, "docker-compose.yml")) ||
			pathExistsOrPermissionDenied(KeysPath(legacyRootStateDir)) {
			return legacyRootStateDir
		}
	}
	return ""
}

func defaultCheckStateDirAccess(dir string, mode stateDirAccessMode) stateDirAccessStatus {
	if _, err := os.Stat(dir); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return stateDirInaccessible
		}
		return stateDirIncomplete
	}
	if !checkIsRoot() {
		if ownerUID, ok := lookupFileOwnerUID(dir); ok && ownerUID == 0 {
			return stateDirInaccessible
		}
	}
	composePath := filepath.Join(dir, "docker-compose.yml")
	keysDir := filepath.Join(dir, "keys")
	keysFile := KeysPath(dir)

	switch mode {
	case accessReadCompose, accessWriteState, accessPurgeState:
		if mode != accessPurgeState {
			if st := probeFileAccess(composePath, os.O_RDONLY); st != stateDirAccessible {
				return st
			}
		} else if pathExistsOrPermissionDenied(composePath) {
			if st := probeFileAccess(composePath, os.O_RDONLY); st == stateDirInaccessible {
				return stateDirInaccessible
			}
		}
		envPath := filepath.Join(dir, ".env")
		if pathExistsOrPermissionDenied(envPath) {
			flag := os.O_RDONLY
			if mode == accessWriteState || mode == accessPurgeState {
				flag = os.O_RDWR
			}
			if st := probeFileAccess(envPath, flag); st == stateDirInaccessible {
				return stateDirInaccessible
			}
		}
		if pathExistsOrPermissionDenied(keysDir) {
			if st := probeDirRead(keysDir); st == stateDirInaccessible {
				return stateDirInaccessible
			}
		}
		if pathExistsOrPermissionDenied(keysFile) {
			if st := probeFileAccess(keysFile, os.O_RDONLY); st == stateDirInaccessible {
				return stateDirInaccessible
			}
		}
		if (mode == accessWriteState || mode == accessPurgeState) && !checkIsRoot() {
			if ownerUID, ok := lookupFileOwnerUID(dir); ok && ownerUID != getCurrentUID() {
				return stateDirInaccessible
			}
		}
		if mode == accessPurgeState && !pathExists(composePath) && !pathExists(keysFile) {
			return stateDirIncomplete
		}
		return stateDirAccessible

	case accessKeysRead:
		if st := probeDirRead(keysDir); st != stateDirAccessible {
			return st
		}
		return probeFileAccess(keysFile, os.O_RDONLY)

	case accessKeysWrite:
		if st := probeDirRead(keysDir); st != stateDirAccessible {
			return st
		}
		if !checkIsRoot() {
			if ownerUID, ok := lookupFileOwnerUID(keysDir); ok && ownerUID != getCurrentUID() {
				return stateDirInaccessible
			}
		}
		return probeFileAccess(keysFile, os.O_RDWR)

	case accessKeysCreate:
		if st := probeDirRead(keysDir); st != stateDirAccessible {
			return st
		}
		if !checkIsRoot() {
			if ownerUID, ok := lookupFileOwnerUID(keysDir); ok && ownerUID != getCurrentUID() {
				return stateDirInaccessible
			}
		}
		if pathExistsOrPermissionDenied(keysFile) {
			if st := probeFileAccess(keysFile, os.O_RDWR); st != stateDirAccessible {
				return st
			}
		}
		return stateDirAccessible
	default:
		return stateDirInaccessible
	}
}

func legacyRootInstallError(legacyDir, targetDir string) error {
	return fmt.Errorf(
		"found existing agbr-kit stack at %s owned by another user (typically installed with `sudo`).\n%s",
		legacyDir,
		formatLegacyMigrationGuidance(legacyDir, targetDir),
	)
}

func formatLegacyMigrationGuidance(legacyDir, targetDir string) string {
	legacyArg := formatShellPath(legacyDir)
	targetArg := formatShellPath(targetDir)
	legacyKeys := formatShellPath(KeysPath(legacyDir))
	targetKeysDir := formatShellPath(filepath.Join(targetDir, "keys"))
	targetKeys := formatShellPath(KeysPath(targetDir))
	return fmt.Sprintf(
		"Option 1 — keep using the existing root-managed install:\n"+
			"  sudo agbr <command> --state-dir %s\n\n"+
			"Option 2 — migrate once to non-root %s (preserves existing connect keys):\n"+
			"  sudo agbr stop --state-dir %s\n"+
			"  mkdir -p %s && chmod 700 %s\n"+
			"  sudo cp %s %s\n"+
			"  sudo chown \"$(id -u):$(id -g)\" %s && chmod 600 %s\n"+
			"  agbr setup -a",
		legacyArg,
		targetArg,
		legacyArg,
		targetKeysDir, targetKeysDir,
		legacyKeys, targetKeys,
		targetKeys, targetKeys,
	)
}

func formatShellPath(p string) string {
	if !strings.ContainsAny(p, " \t\n'\"\\$`!&|;()<>*?[]{}~") {
		return p
	}
	quoted, err := posixShellQuote(p)
	if err != nil {
		return p
	}
	return quoted
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func pathExistsOrPermissionDenied(p string) bool {
	_, err := os.Stat(p)
	return err == nil || errors.Is(err, os.ErrPermission)
}

func probeFileAccess(p string, flag int) stateDirAccessStatus {
	f, err := os.OpenFile(p, flag, 0)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return stateDirInaccessible
		}
		return stateDirIncomplete
	}
	_ = f.Close()
	return stateDirAccessible
}

func probeDirRead(p string) stateDirAccessStatus {
	_, err := os.ReadDir(p)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return stateDirInaccessible
		}
		return stateDirIncomplete
	}
	return stateDirAccessible
}

func validatePurgeDir(dir string) error {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return errors.New("refusing to purge empty state directory path")
	}
	cleaned := filepath.Clean(trimmed)
	absCleaned := cleaned
	if abs, err := filepath.Abs(cleaned); err == nil {
		absCleaned = filepath.Clean(abs)
	}
	canonical := canonicalizePath(absCleaned)
	if isFilesystemRoot(absCleaned) || isFilesystemRoot(canonical) {
		return fmt.Errorf("refusing to purge filesystem root %s", dir)
	}
	if home, err := userHomeDir(); err == nil && strings.TrimSpace(home) != "" {
		absHome := filepath.Clean(strings.TrimSpace(home))
		if abs, absErr := filepath.Abs(absHome); absErr == nil {
			absHome = filepath.Clean(abs)
		}
		// Resolve symlinks on parent dirs without following a symlinked final $HOME component
		// so purging the parent of a symlinked $HOME (e.g. /home when /home/alice -> /data/alice) is refused.
		homeParentCanonical := absHome
		if !isFilesystemRoot(absHome) {
			homeParentCanonical = filepath.Join(canonicalizePath(filepath.Dir(absHome)), filepath.Base(absHome))
		}
		canonicalHome := canonicalizePath(absHome)
		if fileutil.SameCleanPath(absCleaned, absHome) ||
			fileutil.SameCleanPath(canonical, canonicalHome) ||
			fileutil.SameCleanPath(canonical, homeParentCanonical) {
			return fmt.Errorf("refusing to purge user home directory %s", dir)
		}
		if isStrictAncestorDir(canonical, canonicalHome) ||
			isStrictAncestorDir(absCleaned, absHome) ||
			isStrictAncestorDir(canonical, homeParentCanonical) {
			return fmt.Errorf("refusing to purge ancestor of user home directory %s", dir)
		}
	}
	if hasGitMarker(absCleaned) || (canonical != absCleaned && hasGitMarker(canonical)) {
		return fmt.Errorf(
			"refusing to purge directory %s because it contains .git; run `agbr destroy` without --purge to stop containers without deleting files",
			dir,
		)
	}
	return nil
}

func isFilesystemRoot(p string) bool {
	cleaned := filepath.Clean(p)
	if cleaned == "" || cleaned == "." {
		return false
	}
	return cleaned == filepath.Dir(cleaned)
}

func isStrictAncestorDir(candidate, descendant string) bool {
	cur := filepath.Clean(descendant)
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		if fileutil.SameCleanPath(candidate, parent) {
			return true
		}
		cur = parent
	}
}

func hasGitMarker(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, ".git"))
	return err == nil || errors.Is(err, os.ErrPermission)
}

func samePath(a, b string) bool {
	return fileutil.SameCleanPath(canonicalizePath(a), canonicalizePath(b))
}

func canonicalizePath(p string) string {
	cleaned := filepath.Clean(strings.TrimSpace(p))
	if abs, err := filepath.Abs(cleaned); err == nil {
		cleaned = abs
	}
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	// Resolve symlinks on the nearest existing ancestor (e.g. macOS /var -> /private/var)
	// when target path does not exist yet.
	cur := cleaned
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			parts := make([]string, 0, len(tail)+1)
			parts = append(parts, resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				parts = append(parts, tail[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
	}
	return cleaned
}

func runCompose(ctx context.Context, opts LifecycleOptions, args ...string) error {
	stdout, stderr := defaultWriters(opts.Stdout, opts.Stderr)
	dir, _ := normalizeStateDirPath(opts.StateDir)
	composeFile := filepath.Join(dir, "docker-compose.yml")
	fullArgs := append([]string{"compose", "-f", composeFile}, args...)
	return defaultDocker.stream(ctx, dockerStreamOptions{
		Dir:    dir,
		Stdout: stdout,
		Stderr: stderr,
		Args:   fullArgs,
	})
}

func readEnvPort(stateDir string) int {
	envMap := readEnvFile(filepath.Join(stateDir, ".env"))
	if raw := envMap["GATEWAY_PORT"]; raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 65535 {
			return n
		}
	}
	return DefaultGatewayPort
}

func readEnvFile(path string) map[string]string {
	res := make(map[string]string)
	f, err := os.Open(path)
	if err != nil {
		return res
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			res[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return res
}

func updateEnvImages(envPath, gwImage, brImage string) error {
	existing, err := os.ReadFile(envPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	lines := strings.Split(strings.TrimRight(string(existing), "\n"), "\n")
	var out []string
	seenGW, seenBR := false, false
	for _, line := range lines {
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, "AGBR_GATEWAY_IMAGE="):
			out = append(out, "AGBR_GATEWAY_IMAGE="+gwImage)
			seenGW = true
		case strings.HasPrefix(line, "AGBR_BROWSER_IMAGE="):
			out = append(out, "AGBR_BROWSER_IMAGE="+brImage)
			seenBR = true
		default:
			out = append(out, line)
		}
	}
	if !seenGW {
		out = append(out, "AGBR_GATEWAY_IMAGE="+gwImage)
	}
	if !seenBR {
		out = append(out, "AGBR_BROWSER_IMAGE="+brImage)
	}
	return fileutil.WriteAtomic(envPath, []byte(strings.Join(out, "\n")+"\n"), fileutil.AtomicWriteOptions{
		Perm:     0o600,
		ChownUID: -1,
		ChownGID: -1,
	})
}
