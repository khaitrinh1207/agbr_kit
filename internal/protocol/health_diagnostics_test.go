// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
package protocol_test

import (
	"encoding/json"
	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
	"testing"
)

func TestOptInDiagnosticsSurviveGatewayProjection(t *testing.T) {
	cases := []struct {
		raw     string
		present bool
	}{
		{`{"codeMode":{"total":0,"idle":0,"queued":0}}`, false},
		{`{"codeMode":{"total":2,"idle":2,"queued":0,"diagnosticEpoch":"local-test","readyContexts":0,"timings":{"executorRun":{"count":2,"sumMs":7,"maxMs":5,"bucketUpperMs":[5],"bucketCounts":[2,0]}}}}`, true},
	}
	for _, tc := range cases {
		var h protocol.HealthResponse
		if e := json.Unmarshal([]byte(tc.raw), &h); e != nil {
			t.Fatal(e)
		}
		out, e := json.Marshal(h)
		if e != nil {
			t.Fatal(e)
		}
		var r struct {
			CodeMode map[string]interface{} `json:"codeMode"`
		}
		if e = json.Unmarshal(out, &r); e != nil {
			t.Fatal(e)
		}
		for _, k := range []string{"readyContexts", "diagnosticEpoch", "timings"} {
			_, ok := r.CodeMode[k]
			if ok != tc.present {
				t.Fatalf("%s presence %v", k, ok)
			}
		}
		if tc.present && (h.CodeMode.ReadyContexts == nil || *h.CodeMode.ReadyContexts != 0 || h.CodeMode.Timings["executorRun"].Count != 2) {
			t.Fatal("invalid projection")
		}
	}
}
