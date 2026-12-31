// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/auth"
	"github.com/khaitrinh1207/agbr_kit/internal/client"
	"github.com/khaitrinh1207/agbr_kit/internal/gateway"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"github.com/khaitrinh1207/agbr_kit/internal/proxy"
)

// healthyGateway runs a gateway with a browser that reports ready, and returns its port and a key
// it accepts.
func healthyGateway(t *testing.T) (port int, key string) {
	t.Helper()
	keysFile := filepath.Join(t.TempDir(), "keys.json")
	key, _, err := auth.Add(keysFile, "", "init")
	if err != nil {
		t.Fatal(err)
	}
	keystore, err := auth.LoadKeystore(keysFile)
	if err != nil {
		t.Fatal(err)
	}
	// A short directory keeps the socket path under the 104-byte macOS limit.
	sockDir, err := os.MkdirTemp("", "bb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "s")
	listener, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(protocol.HealthResponse{
				BrowserReadiness: &protocol.BrowserReadiness{State: "ready"},
				OK:               true,
			})
		}),
	}
	go func() { _ = browser.Serve(listener) }()
	t.Cleanup(func() { _ = browser.Close() })

	gw, err := gateway.NewServer(gateway.ServerConfig{
		Keystore:        keystore,
		SplitProxy:      proxy.NewSplitProxy(proxy.SplitProxyConfig{}),
		BrowserSockPath: sockPath,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(gw.Close)
	server := httptest.NewServer(gw)
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr).Port, key
}

// grantedProfile is a saved profile holding everything its server has been allowed to reach.
func grantedProfile(t *testing.T, target string) (string, client.Profile) {
	t.Helper()
	profile := client.Profile{
		Transport:  client.TransportSSH,
		SSHTarget:  target,
		RemotePort: client.DefaultRemotePort,
		ConnectKey: testKey(t),
		VPNDomains: []string{"app.internal.example"},
		VPNCIDRs:   []string{"10.0.0.0/8"},
		AllowPorts: []int{443, 8443},
		LocalPorts: []int{3000},
		LocalCA:    []string{"/tmp/ca.pem"},
	}
	path := filepath.Join(t.TempDir(), "profiles.json")
	if err := client.SaveProfiles(path, &client.ProfilesFile{
		Version: client.ProfilesVersion, DefaultProfile: "prod",
		Profiles: map[string]client.Profile{"prod": profile},
	}); err != nil {
		t.Fatal(err)
	}
	return path, profile
}

func TestInitKeepsTheOldProfileWhenTheNewConnectionFails(t *testing.T) {
	initEnv(t)
	path, old := grantedProfile(t, "ubuntu@old")
	before := readFile(t, path)
	key := testKey(t)
	// The key can be created, but the tunnel to the gateway cannot be opened.
	fakeSSH(t, `case "$*" in *"keys create"*) echo '{"connectKey":"`+key+`"}';; *) exit 255;; esac`)

	code, stdout, stderr := runInitCLI(t, "", "--ssh", "ubuntu@new", "--profiles-file", path)

	if code == exitOK {
		t.Fatalf("expected a failed check: %s", stdout)
	}
	if after := readFile(t, path); after != before {
		t.Fatalf("profile of %s was changed:\n%s", old.SSHTarget, after)
	}
	kid := strings.Split(key, "_")[2]
	if !strings.Contains(stderr, "agbr keys revoke "+kid) {
		t.Errorf("no revoke hint for the unsaved key: %s", stderr)
	}
	if !strings.Contains(stderr, "not changed") || strings.Contains(stdout, "Saved profile") {
		t.Errorf("unclear about saving: %s%s", stdout, stderr)
	}
	if strings.Contains(stdout+stderr, key) {
		t.Fatalf("connect key was printed")
	}
}

func TestInitSavesTheProfileAfterTheConnectionCheck(t *testing.T) {
	initEnv(t)
	port, key := healthyGateway(t)
	path := filepath.Join(t.TempDir(), "profiles.json")

	code, stdout, stderr := runInitCLI(t, key+"\n", "--ssh", "local", "--key-stdin",
		"--port", strconv.Itoa(port), "--profiles-file", path)

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	if savedProfile(t, path, "local").ConnectKey != key {
		t.Fatal("profile not saved")
	}
	verified, saved := strings.Index(stdout, "Connection verified"), strings.Index(stdout, "Saved profile")
	if verified < 0 || saved < verified {
		t.Errorf("saved before the check:\n%s", stdout)
	}
}

func TestInitDropsGrantsWhenTheProfileMovesToAnotherServer(t *testing.T) {
	initEnv(t)
	path, _ := grantedProfile(t, "ubuntu@old")

	code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@new", "--key-stdin", "--skip-check",
		"--profiles-file", path)

	if code != exitOK {
		t.Fatalf("exit %d: %s", code, stderr)
	}
	got := savedProfile(t, path, "prod")
	if len(got.VPNDomains)+len(got.VPNCIDRs)+len(got.LocalPorts)+len(got.LocalCA) != 0 ||
		!reflect.DeepEqual(got.AllowPorts, []int{80, 443}) {
		t.Fatalf("the new server inherited grants: %+v", got)
	}
	for _, want := range []string{"VPN domains", "VPN CIDRs", "allowed ports", "local ports", "local TLS"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the note misses %q: %s", want, stderr)
		}
	}
}

func TestInitKeepsGrantsForTheSameServer(t *testing.T) {
	cases := map[string]func(*client.Profile){
		"saved by init": func(*client.Profile) {},
		// Hand-written profiles may leave the defaults out.
		"defaults left out": func(p *client.Profile) { p.Transport, p.RemotePort = "", 0 },
	}
	for name, edit := range cases {
		t.Run(name, func(t *testing.T) {
			initEnv(t)
			path, want := grantedProfile(t, "ubuntu@vps")
			edited := want
			edit(&edited)
			if err := client.SaveProfiles(path, &client.ProfilesFile{
				Version: client.ProfilesVersion, Profiles: map[string]client.Profile{"prod": edited},
			}); err != nil {
				t.Fatal(err)
			}

			code, _, stderr := runInitCLI(t, testKey(t)+"\n", "--ssh", "ubuntu@vps", "--key-stdin", "--skip-check",
				"--profiles-file", path)

			if code != exitOK {
				t.Fatalf("exit %d: %s", code, stderr)
			}
			got := savedProfile(t, path, "prod")
			got.ConnectKey = want.ConnectKey
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("grants changed:\n got %+v\nwant %+v", got, want)
			}
		})
	}
}
