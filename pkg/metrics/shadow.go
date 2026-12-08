// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package metrics

import "github.com/prometheus/client_golang/prometheus"

const (
	LblShadowCmd    = "cmd"
	LblShadowAction = "action"
	LblShadowReason = "reason"
	LblShadowResult = "result"
)

var (
	ShadowRequestsCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: ModuleProxy,
			Subsystem: LabelShadow,
			Name:      "requests_total",
			Help:      "Total shadow-classified client commands by command type and routing action.",
		}, []string{LblShadowCmd, LblShadowAction})

	ShadowSkippedCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: ModuleProxy,
			Subsystem: LabelShadow,
			Name:      "skipped_total",
			Help:      "Total commands skipped from shadow comparison by skip category.",
		}, []string{LblShadowReason})

	ShadowDroppedCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: ModuleProxy,
			Subsystem: LabelShadow,
			Name:      "dropped_total",
			Help:      "Total shadow tasks dropped without blocking the primary path by reason.",
		}, []string{LblShadowReason})

	ShadowResyncCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: ModuleProxy,
			Subsystem: LabelShadow,
			Name:      "resync_total",
			Help:      "Total shadow session state resynchronization attempts by result.",
		}, []string{LblShadowResult})

	ShadowTsFetchDurationHistogram = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Namespace: ModuleProxy,
			Subsystem: LabelShadow,
			Name:      "ts_fetch_duration_seconds",
			Help:      "Bucketed histogram of shadow read timestamp fetch latency in seconds.",
			Buckets:   prometheus.ExponentialBuckets(0.00005, 2, 18),
		})
)
