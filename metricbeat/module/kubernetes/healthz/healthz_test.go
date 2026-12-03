// Licensed to Elasticsearch B.V. under one or more contributor
// license agreements. See the NOTICE file distributed with
// this work for additional information regarding copyright
// ownership. Elasticsearch B.V. licenses this file to you under
// the Apache License, Version 2.0 (the "License"); you may
// not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied. See the License for the
// specific language governing permissions and limitations
// under the License.

package healthz

import "testing"

func TestIsHealthyResponse(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{name: "ok", body: "ok", want: true},
		{name: "trailing newline", body: "ok\n", want: true},
		{name: "case insensitive", body: "OK", want: true},
		{name: "unhealthy", body: "not ok", want: false},
		{name: "empty", body: "", want: false},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := isHealthyResponse([]byte(test.body)); got != test.want {
				t.Fatalf("isHealthyResponse(%q) = %v, want %v", test.body, got, test.want)
			}
		})
	}
}
