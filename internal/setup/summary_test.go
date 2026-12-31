// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package setup

import (
	"bytes"
	"strings"
	"testing"
)

const summaryTestKey = "agbr_v1_example"

func summaryFor(t *testing.T, sshConnection string, res SetupResult) string {
	t.Helper()
	t.Setenv("USER", "ubuntu")
	t.Setenv("SSH_CONNECTION", sshConnection)
	var out bytes.Buffer
	printSetupSummary(&out, &res)
	return out.String()
}

func TestSSHTargetHintKeepsAnUnusualUserNameOutOfTheCommand(t *testing.T) {
	for _, user := range []string{"a;rm -rf x", `DOM\me`, "$(id)"} {
		if got, _ := sshTargetHint(user, "198.51.100.7 50000 203.0.113.10 22"); got != "user@203.0.113.10" {
			t.Errorf("%q: %s", user, got)
		}
	}
}

func TestSetupSummaryTellsTheNextStep(t *testing.T) {
	cases := map[string]struct {
		sshConnection, target string
	}{
		"public server address":  {"198.51.100.7 50000 203.0.113.10 22", "ubuntu@203.0.113.10"},
		"server behind NAT":      {"198.51.100.7 50000 10.0.0.5 22", "ubuntu@your-server"},
		"loopback":               {"127.0.0.1 50000 127.0.0.1 22", "ubuntu@your-server"},
		"not reached over SSH":   {"", "ubuntu@your-server"},
		"malformed SSH variable": {"garbage", "ubuntu@your-server"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := summaryFor(t, tc.sshConnection, SetupResult{GatewayPort: DefaultGatewayPort, ConnectKey: summaryTestKey})

			// No --client for a person, who is asked; a coding agent names itself.
			for _, want := range []string{
				"npx -y @agbr-kit/mcp init --ssh " + tc.target + " --write\n",
				"npx -y @agbr-kit/mcp init --ssh " + tc.target + " --write --client <your agent name>",
			} {
				if !strings.Contains(out, want) {
					t.Errorf("missing %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, "--port") {
				t.Errorf("default port should not be passed:\n%s", out)
			}
		})
	}
}

func TestSetupSummaryAsksToReplaceTheAddressItCannotGuess(t *testing.T) {
	cases := map[string]struct {
		sshConnection string
		replace       bool
	}{
		"guessed":              {"198.51.100.7 50000 203.0.113.10 22", false},
		"not reached over SSH": {"", true},
		"custom SSH port":      {"198.51.100.7 50000 203.0.113.10 2222", true},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			out := summaryFor(t, tc.sshConnection, SetupResult{GatewayPort: DefaultGatewayPort, ConnectKey: summaryTestKey})

			if got := strings.Contains(out, "Replace ubuntu@your-server"); got != tc.replace {
				t.Errorf("replace hint = %v, want %v:\n%s", got, tc.replace, out)
			}
			if got := strings.Contains(out, "--ssh ubuntu@your-server "); got != tc.replace {
				t.Errorf("placeholder target = %v, want %v:\n%s", got, tc.replace, out)
			}
		})
	}
}

func TestSetupSummaryExplainsTheKeyAndKeepsItOutOfTheAgentPrompt(t *testing.T) {
	out := summaryFor(t, "", SetupResult{GatewayPort: DefaultGatewayPort, ConnectKey: summaryTestKey})

	prompt, fallback, found := strings.Cut(out, "Only if your computer cannot SSH")
	if !found {
		t.Fatalf("no manual fallback section:\n%s", out)
	}
	if strings.Contains(prompt, summaryTestKey) {
		t.Errorf("key printed inside the copy-paste instructions:\n%s", out)
	}
	for _, want := range []string{summaryTestKey, "password for this server"} {
		if !strings.Contains(fallback, want) {
			t.Errorf("fallback misses %q:\n%s", want, fallback)
		}
	}
}

func TestSetupSummaryPassesACustomPortAndOmitsAReusedKey(t *testing.T) {
	out := summaryFor(t, "", SetupResult{GatewayPort: 9400, ConnectKey: summaryTestKey, ReusedKey: true})

	if !strings.Contains(out, "--port 9400") {
		t.Errorf("custom port missing:\n%s", out)
	}
	if strings.Contains(out, summaryTestKey) {
		t.Errorf("reused key printed:\n%s", out)
	}
	if !strings.Contains(out, "agbr keys create") {
		t.Errorf("no way to get a key by hand:\n%s", out)
	}
}
