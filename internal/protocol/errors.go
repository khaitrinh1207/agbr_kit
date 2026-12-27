// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

// Layer identifies the architectural boundary where a failure occurred.
type Layer string

const (
	LayerTransport     Layer = "transport"
	LayerAuth          Layer = "auth"
	LayerRouting       Layer = "routing"
	LayerSandbox       Layer = "sandbox"
	LayerAdmission     Layer = "admission"
	LayerPlaywrightMCP Layer = "playwright-mcp"
	LayerBrowser       Layer = "browser"
)

// AllLayers lists all seven canonical diagnostic layers.
var AllLayers = []Layer{
	LayerTransport,
	LayerAuth,
	LayerRouting,
	LayerSandbox,
	LayerAdmission,
	LayerPlaywrightMCP,
	LayerBrowser,
}

// Code identifies a machine-readable failure condition within a Layer.
type Code string

const (
	// Transport layer codes.
	CodeSSHPassphraseLocked Code = "ssh_passphrase_locked" //nolint:gosec // error code identifier, not a credential
	CodeSSHHostKeyUnknown   Code = "ssh_host_key_unknown"
	CodeSSHAuthDenied       Code = "ssh_auth_denied"
	CodeSSHConnectFailed    Code = "ssh_connect_failed"
	CodeLocalConnectFailed  Code = "local_connect_failed"
	CodeProtocolMismatch    Code = "protocol_mismatch"
	CodeTunnelClosed        Code = "tunnel_closed"

	// Auth layer codes.
	CodeKeyMissing       Code = "key_missing"
	CodeKeyInvalid       Code = "key_invalid"
	CodeKeyRevoked       Code = "key_revoked"
	CodeSessionForbidden Code = "session_forbidden"

	// Routing layer codes.
	CodeVPNNotAllowlisted      Code = "vpn_not_allowlisted"
	CodeVPNPortDenied          Code = "vpn_port_denied"
	CodeVPNDomainInLocalSubnet Code = "vpn_domain_in_local_subnet"
	CodeSSRFIPBlocked          Code = "ssrf_ip_blocked"
	CodeDirectPortDenied       Code = "direct_port_denied"
	CodeModeBDialFailed        Code = "modeb_dial_failed"

	// Sandbox layer codes.
	CodeUploadDisabledUnsafeRoot Code = "upload_disabled_unsafe_root"
	CodeUploadOutsideRoot        Code = "upload_outside_root"
	CodeUploadSymlinkEscape      Code = "upload_symlink_escape"
	CodeUploadSecretDenied       Code = "upload_secret_denied"
	CodeUploadNotRegularFile     Code = "upload_not_regular_file"
	CodeFileTooLarge             Code = "file_too_large"
	CodeSessionQuotaExceeded     Code = "session_quota_exceeded"
	CodeStagingDiskFull          Code = "staging_disk_full"

	// Admission layer codes.
	CodeMemoryLimitReached Code = "memory_limit_reached"
	CodeShmLimitReached    Code = "shm_limit_reached"
	CodeDiskLimitReached   Code = "disk_limit_reached"
	CodeQueueFull          Code = "queue_full"
	CodeQueueTimeout       Code = "queue_timeout"

	// Playwright MCP layer codes.
	CodeSessionNotFound     Code = "session_not_found"
	CodeSessionBusy         Code = "session_busy"
	CodeHumanTakeoverActive Code = "human_takeover_active"
	CodeResponseTooLarge    Code = "response_too_large"
	CodeRunCodeTimeout      Code = "run_code_timeout"
	CodeToolExecutionFailed Code = "tool_execution_failed"

	// Browser layer codes.
	CodeWorkerLaunchFailed Code = "worker_launch_failed"
	CodeSeccompRejected    Code = "seccomp_rejected"
	CodeContextClosed      Code = "context_closed"
	CodeMaxPagesExceeded   Code = "max_pages_exceeded"
	CodeTabGone            Code = "tab_gone"
)

// CodesByLayer maps each Layer to its complete set of canonical Codes.
var CodesByLayer = map[Layer][]Code{
	LayerTransport: {
		CodeSSHPassphraseLocked,
		CodeSSHHostKeyUnknown,
		CodeSSHAuthDenied,
		CodeSSHConnectFailed,
		CodeLocalConnectFailed,
		CodeProtocolMismatch,
		CodeTunnelClosed,
	},
	LayerAuth: {
		CodeKeyMissing,
		CodeKeyInvalid,
		CodeKeyRevoked,
		CodeSessionForbidden,
	},
	LayerRouting: {
		CodeVPNNotAllowlisted,
		CodeVPNPortDenied,
		CodeVPNDomainInLocalSubnet,
		CodeSSRFIPBlocked,
		CodeDirectPortDenied,
		CodeModeBDialFailed,
	},
	LayerSandbox: {
		CodeUploadDisabledUnsafeRoot,
		CodeUploadOutsideRoot,
		CodeUploadSymlinkEscape,
		CodeUploadSecretDenied,
		CodeUploadNotRegularFile,
		CodeFileTooLarge,
		CodeSessionQuotaExceeded,
		CodeStagingDiskFull,
	},
	LayerAdmission: {
		CodeMemoryLimitReached,
		CodeShmLimitReached,
		CodeDiskLimitReached,
		CodeQueueFull,
		CodeQueueTimeout,
	},
	LayerPlaywrightMCP: {
		CodeSessionNotFound,
		CodeSessionBusy,
		CodeHumanTakeoverActive,
		CodeResponseTooLarge,
		CodeRunCodeTimeout,
		CodeToolExecutionFailed,
	},
	LayerBrowser: {
		CodeWorkerLaunchFailed,
		CodeSeccompRejected,
		CodeContextClosed,
		CodeMaxPagesExceeded,
		CodeTabGone,
	},
}

// StructuredError is the canonical cross-language diagnostic envelope.
type StructuredError struct {
	Layer         Layer  `json:"layer"`
	Code          Code   `json:"code"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlationId"`
	Remediation   string `json:"remediation"`
}

// ErrorParams groups fields used to construct a StructuredError.
type ErrorParams struct {
	Layer         Layer
	Code          Code
	Message       string
	CorrelationID string
	Remediation   string
}

// NewError constructs a StructuredError, generating a correlation ID if omitted.
func NewError(params ErrorParams) *StructuredError {
	corrID := params.CorrelationID
	if corrID == "" {
		corrID = NewCorrelationID()
	}
	return &StructuredError{
		Layer:         params.Layer,
		Code:          params.Code,
		Message:       params.Message,
		CorrelationID: corrID,
		Remediation:   params.Remediation,
	}
}

// Error formats the structured error for logs and CLI stderr output.
func (e *StructuredError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Remediation != "" {
		return fmt.Sprintf("%s: %s: %s (remediation: %s)", e.Layer, e.Code, e.Message, e.Remediation)
	}
	return fmt.Sprintf("%s: %s: %s", e.Layer, e.Code, e.Message)
}

// NewCorrelationID returns a short random hex correlation identifier.
func NewCorrelationID() string {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "corr-fallback"
	}
	return "corr-" + hex.EncodeToString(raw[:])
}

// IsCode checks whether err wraps a StructuredError with the given canonical code.
func IsCode(err error, code Code) bool {
	var se *StructuredError
	if !errors.As(err, &se) {
		return false
	}
	return se.Code == code
}

// IsPermanentTunnelError reports whether err represents a non-retryable authentication,
// SSH configuration, or protocol mismatch failure where reconnecting would spin futilely.
func IsPermanentTunnelError(err error) bool {
	var se *StructuredError
	if !errors.As(err, &se) {
		return false
	}
	switch se.Code {
	case CodeKeyRevoked,
		CodeKeyInvalid,
		CodeKeyMissing,
		CodeSSHAuthDenied,
		CodeSSHPassphraseLocked,
		CodeSSHHostKeyUnknown,
		CodeProtocolMismatch:
		return true
	default:
		return false
	}
}

// IsSSHSetupError reports whether err is an SSH refusal that a person can repair on this computer
// (unlock a key, accept a host key, fix a key pair) while the client keeps running. Retrying it in a
// loop is useless, but a later request may try again.
func IsSSHSetupError(err error) bool {
	return IsCode(err, CodeSSHAuthDenied) || IsCode(err, CodeSSHPassphraseLocked) || IsCode(err, CodeSSHHostKeyUnknown)
}

// WriteHTTPError serializes a StructuredError as application/json with statusCode.
func WriteHTTPError(w http.ResponseWriter, statusCode int, se *StructuredError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(se)
}
