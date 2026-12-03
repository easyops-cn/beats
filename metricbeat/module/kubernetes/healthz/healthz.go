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

import (
	"fmt"
	"net"
	"strings"

	"github.com/elastic/beats/v7/metricbeat/helper"
	"github.com/elastic/beats/v7/metricbeat/mb"
	"github.com/elastic/beats/v7/metricbeat/mb/parse"
	k8smod "github.com/elastic/beats/v7/metricbeat/module/kubernetes"
	"github.com/elastic/beats/v7/metricbeat/module/kubernetes/util"
	"github.com/elastic/elastic-agent-autodiscover/kubernetes"
	"github.com/elastic/elastic-agent-libs/mapstr"
)

const (
	defaultScheme = "http"
	defaultPath   = "/healthz"
)

var hostParser = parse.URLHostParserBuilder{
	DefaultScheme: defaultScheme,
	DefaultPath:   defaultPath,
}.Build()

func init() {
	mb.Registry.MustAddMetricSet("kubernetes", "healthz", New,
		mb.WithHostParser(hostParser),
		mb.DefaultMetricSet(),
	)
}

type MetricSet struct {
	mb.BaseMetricSet
	http     *helper.HTTP
	enricher util.Enricher
	nodeName string
}

type metricSetConfig struct {
	Node string `config:"node"`
}

func New(base mb.BaseMetricSet) (mb.MetricSet, error) {
	http, err := helper.NewHTTP(base)
	if err != nil {
		return nil, err
	}
	mod, ok := base.Module().(k8smod.Module)
	if !ok {
		return nil, fmt.Errorf("must be child of kubernetes module")
	}
	config := metricSetConfig{}
	if err := base.Module().UnpackConfig(&config); err != nil {
		return nil, fmt.Errorf("failed to unpack kubernetes configuration: %w", err)
	}
	if config.Node == "" {
		config.Node = mHost(base.HostData().Host)
	}

	return &MetricSet{
		BaseMetricSet: base,
		http:          http,
		enricher:      util.NewResourceMetadataEnricher(base, &kubernetes.Node{}, mod.GetMetricsRepo(), true),
		nodeName:      config.Node,
	}, nil
}

func (m *MetricSet) Fetch(reporter mb.ReporterV2) {
	m.enricher.Start()

	status := int64(1)
	if body, err := m.http.FetchContentWithLimit(1024); err != nil || !isHealthyResponse(body) {
		status = 0
		if err != nil {
			m.Logger().Debugf("kubelet healthz check failed: %v", err)
		}
	}

	event := mapstr.M{
		"name":   m.nodeName,
		"status": status,
	}
	util.EnrichForReporter(m.enricher, []mapstr.M{event}, reporter)

	created, err := util.CreateEvent(event, "kubernetes.healthz")
	if err != nil {
		reporter.Error(err)
		return
	}
	if !reporter.Event(created) {
		m.Logger().Debug("error trying to emit healthz event")
	}
}

func mHost(host string) string {
	if parsed, _, err := net.SplitHostPort(host); err == nil {
		return parsed
	}
	return strings.Trim(host, "[]")
}

func (m *MetricSet) Close() error {
	m.enricher.Stop()
	return nil
}

func isHealthyResponse(body []byte) bool {
	return strings.EqualFold(strings.TrimSpace(string(body)), "ok")
}
