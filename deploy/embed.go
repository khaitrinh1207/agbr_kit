// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package deploy

import _ "embed"

//go:embed docker-compose.yml.tmpl
var ComposeTemplate string

//go:embed chrome-seccomp.json
var ChromeSeccompJSON []byte
