// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	remoteKeyTimeout = 30 * time.Second
	// A per-user install is missing from the PATH of a non-interactive shell.
	remoteAgbrPath = `PATH=$PATH:$HOME/.local/bin `
	// The gateway reloads keys.json every auth.DefaultPollInterval.
	newKeyRetryPause = time.Second
	newKeyMaxTries   = 6
)

var (
	unsafeLabelChars  = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	connectKeyPattern = regexp.MustCompile(auth.KeyPrefix + `[A-Za-z0-9_-]+`)
	errSSHFailed      = errors.New("ssh could not connect")
)

// redactKeys cleans ssh output before it is shown: a wrapper or trace may copy the reply into it.
func redactKeys(text string) string {
	return connectKeyPattern.ReplaceAllString(strings.TrimSpace(text), auth.KeyPrefix+"[redacted]")
}

func sshBinary() string {
	if bin := strings.TrimSpace(os.Getenv(client.EnvSSHBin)); bin != "" {
		return bin
	}
	return "ssh"
}

func sshOptions() []string {
	var args []string
	for _, opt := range client.ParseCSVList(os.Getenv(client.EnvSSHOpts)) {
		args = append(args, "-o", opt)
	}
	return args
}

// waitForNewKey repeats check while the gateway does not know a just-created key yet.
func waitForNewKey(ctx context.Context, check func() error) error {
	err := check()
	for try := 1; try < newKeyMaxTries; try++ {
		var rejected *protocol.StructuredError
		if !errors.As(err, &rejected) || rejected.Code != protocol.CodeKeyInvalid {
			break
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(newKeyRetryPause):
		}
		err = check()
	}
	return err
}

// savedProfileNamed returns the named profile. A missing file is not an error.
func savedProfileNamed(profilesPath, name string) (client.Profile, bool, error) {
	if profilesPath == "" {
		defaultPath, err := client.DefaultProfilesPath()
		if err != nil {
			return client.Profile{}, false, err
		}
		profilesPath = defaultPath
	}
	pf, err := client.LoadProfiles(profilesPath)
	if errors.Is(err, os.ErrNotExist) {
		return client.Profile{}, false, nil
	}
	if err != nil {
		return client.Profile{}, false, fmt.Errorf("load %s: %w", profilesPath, err)
	}
	prof, found := pf.Profiles[name]
	return prof, found, nil
}

// createKeyOverSSH mints a connect key on the server. SSH access already implies control of the
// server, and stdout is never echoed because it carries the raw key.
func createKeyOverSSH(ctx context.Context, target string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, remoteKeyTimeout)
	defer cancel()

	host, err := os.Hostname()
	if err != nil || host == "" {
		host = "workstation"
	}
	remote := remoteAgbrPath + `agbr keys create --json --label init-` +
		unsafeLabelChars.ReplaceAllString(host, "-")

	// The operator's options come first: OpenSSH keeps the first value of each.
	args := append(sshOptions(), "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", target, remote)
	cmd := exec.CommandContext(ctx, sshBinary(), args...) //nolint:gosec // the operator's own ssh binary and target; "--" stops option injection
	cmd.Env = client.ScrubSensitiveEnv(os.Environ())
	cmd.WaitDelay = 5 * time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// ssh exits 255 for its own failures; other codes come from the remote command.
		var exit *exec.ExitError
		sshFailed := !errors.As(err, &exit) || exit.ExitCode() == 255 || ctx.Err() != nil
		failure := fmt.Errorf("%w: %s", err, redactKeys(stderr.String()))
		if sshFailed {
			failure = fmt.Errorf("%w: %w", errSSHFailed, failure)
		}
		// The connection can drop after the server has already answered.
		if key, ok := keyFromReply(stdout.Bytes()); ok {
			if parsed, parseErr := auth.ParseConnectKey(key); parseErr == nil {
				failure = fmt.Errorf("%w\nThe server had already created a key; revoke it with: %s", failure, revokeCommand(target, parsed.Kid))
			}
		}
		return "", failure
	}

	if key, ok := keyFromReply(stdout.Bytes()); ok {
		return key, nil
	}
	return "", fmt.Errorf("the server reply holds no connect key; check `agbr keys list` there for an unused init-%s key",
		unsafeLabelChars.ReplaceAllString(host, "-"))
}

// revokeCommand removes a key init created and did not keep. It is single quoted so that the
// server, not this machine, expands the variables.
func revokeCommand(target, kid string) string {
	command := "ssh"
	for _, arg := range sshOptions() {
		command += " " + shellArg(arg)
	}
	return fmt.Sprintf("%s %s '%sagbr keys revoke %s'", command, shellArg(target), remoteAgbrPath, kid)
}

// keyFromReply finds the key in the JSON reply, which shell startup files may print before.
func keyFromReply(out []byte) (string, bool) {
	for {
		start := bytes.IndexByte(out, '{')
		if start < 0 {
			return "", false
		}
		out = out[start:]
		var created struct {
			ConnectKey string `json:"connectKey"`
		}
		if json.NewDecoder(bytes.NewReader(out)).Decode(&created) == nil {
			if _, err := auth.ParseConnectKey(created.ConnectKey); err == nil {
				return created.ConnectKey, true
			}
		}
		out = out[1:]
	}
}
