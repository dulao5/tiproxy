// Copyright 2023 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package observer

import (
	"context"
	"time"

	"github.com/pingcap/tiproxy/lib/config"
	"github.com/pingcap/tiproxy/lib/util/retry"
	"github.com/pingcap/tiproxy/pkg/manager/infosync"
	"github.com/pingcap/tiproxy/pkg/metrics"
	"go.uber.org/zap"
)

var _ BackendFetcher = (*PDFetcher)(nil)
var _ BackendFetcher = (*ShadowFetcher)(nil)
var _ BackendFetcher = (*StaticFetcher)(nil)
var _ BackendFetcher = (*FallbackFetcher)(nil)

// BackendFetcher is an interface to fetch the backend list.
type BackendFetcher interface {
	GetBackendList(context.Context) (map[string]*BackendInfo, error)
}

// TopologyFetcher is an interface to fetch the tidb topology from ETCD.
type TopologyFetcher interface {
	GetTiDBTopology(ctx context.Context) (map[string]*infosync.TiDBTopologyInfo, error)
	// HasBackendClusters reports whether dynamic PD-backed clusters are configured at all.
	HasBackendClusters() bool
}

// PDFetcher fetches backend list from PD.
type PDFetcher struct {
	tpFetcher TopologyFetcher
	logger    *zap.Logger
	config    *config.HealthCheck
}

func NewPDFetcher(tpFetcher TopologyFetcher, logger *zap.Logger, config *config.HealthCheck) *PDFetcher {
	config.Check()
	return &PDFetcher{
		tpFetcher: tpFetcher,
		logger:    logger,
		config:    config,
	}
}

func (pf *PDFetcher) GetBackendList(ctx context.Context) (map[string]*BackendInfo, error) {
	backends := pf.fetchBackendList(ctx)
	infos := make(map[string]*BackendInfo, len(backends))
	for key, backend := range backends {
		// Unconditionally exclude read-only backends (e.g. role=read-only or
		// /topology/tidb-rs/) from the primary read/write routing pool regardless
		// of balance.label-name configuration.
		if backend.IsReadOnly() {
			pf.logger.Debug("skip read-only backend in primary pool",
				zap.String("backend_id", key), zap.String("addr", backend.Addr))
			continue
		}
		infos[key] = &BackendInfo{
			Addr:        backend.Addr,
			ClusterName: backend.ClusterName,
			Labels:      backend.Labels,
			IP:          backend.IP,
			StatusPort:  backend.StatusPort,
		}
	}
	return infos, nil
}

// ShadowFetcher collects read-only backends for shadow-read execution from both
// dynamic PD topology (role=read-only or /topology/tidb-rs/) and optional static
// [shadow].backends configuration.
type ShadowFetcher struct {
	tpFetcher TopologyFetcher
	cfgGetter config.ConfigGetter
	logger    *zap.Logger
}

func NewShadowFetcher(tpFetcher TopologyFetcher, cfgGetter config.ConfigGetter, logger *zap.Logger) *ShadowFetcher {
	return &ShadowFetcher{
		tpFetcher: tpFetcher,
		cfgGetter: cfgGetter,
		logger:    logger,
	}
}

func (sf *ShadowFetcher) GetBackendList(ctx context.Context) (map[string]*BackendInfo, error) {
	if sf.cfgGetter == nil {
		return map[string]*BackendInfo{}, nil
	}
	cfg := sf.cfgGetter.GetConfig()
	if cfg == nil || !cfg.Shadow.Enabled {
		return map[string]*BackendInfo{}, nil
	}

	infos := make(map[string]*BackendInfo)
	seenAddrs := make(map[string]struct{})
	var dynamicErr error

	if sf.tpFetcher != nil && sf.tpFetcher.HasBackendClusters() {
		backends, err := sf.tpFetcher.GetTiDBTopology(ctx)
		if err != nil {
			dynamicErr = err
			if ctx.Err() == nil && sf.logger != nil {
				sf.logger.Warn("fetch shadow backend topology failed", zap.Error(err))
			}
		} else {
			for key, backend := range backends {
				if !backend.IsReadOnly() {
					continue
				}
				infos[key] = &BackendInfo{
					Addr:        backend.Addr,
					ClusterName: backend.ClusterName,
					Labels:      backend.Labels,
					IP:          backend.IP,
					StatusPort:  backend.StatusPort,
					ReadOnly:    true,
				}
				seenAddrs[backend.Addr] = struct{}{}
			}
		}
	}

	for _, addr := range cfg.Shadow.Backends {
		if addr == "" {
			continue
		}
		if _, exists := seenAddrs[addr]; exists {
			continue
		}
		infos[addr] = &BackendInfo{
			Addr:     addr,
			ReadOnly: true,
		}
		seenAddrs[addr] = struct{}{}
	}

	if len(infos) == 0 && dynamicErr != nil {
		return nil, dynamicErr
	}
	return infos, nil
}

// FallbackFetcher preserves the legacy behavior that static backend.instances still work before
// any backend cluster is configured, and automatically switches to PD-backed topology afterwards.
type FallbackFetcher struct {
	tpFetcher TopologyFetcher
	dynamic   BackendFetcher
	static    BackendFetcher
}

func NewFallbackFetcher(tpFetcher TopologyFetcher, dynamic BackendFetcher, static BackendFetcher) *FallbackFetcher {
	return &FallbackFetcher{
		tpFetcher: tpFetcher,
		dynamic:   dynamic,
		static:    static,
	}
}

func (ff *FallbackFetcher) GetBackendList(ctx context.Context) (map[string]*BackendInfo, error) {
	if !ff.tpFetcher.HasBackendClusters() {
		return ff.static.GetBackendList(ctx)
	}
	return ff.dynamic.GetBackendList(ctx)
}

func (pf *PDFetcher) fetchBackendList(ctx context.Context) map[string]*infosync.TiDBTopologyInfo {
	var backends map[string]*infosync.TiDBTopologyInfo
	// The jobs of PDFetcher all rely on the topology, so we retry infinitely.
	err := retry.RetryNotify(func() error {
		var err error
		backends, err = pf.tpFetcher.GetTiDBTopology(ctx)
		return err
	}, ctx, pf.config.RetryInterval, retry.InfiniteCnt,
		func(err error, duration time.Duration) {
			// Ignore errors when TiProxy shuts down.
			if ctx.Err() != nil {
				return
			}
			pf.logger.Error("fetch backend list failed, retrying", zap.Error(err))
			metrics.ServerErrCounter.WithLabelValues("fetchBackendList").Inc()
		}, 10)

	// Must be cancelled if err != nil, we do not log errors.
	if err != nil {
		return nil
	}
	return backends
}

// StaticFetcher uses configured static addrs. This is only used for testing.
type StaticFetcher struct {
	backends map[string]*BackendInfo
}

func NewStaticFetcher(staticAddrs []string) *StaticFetcher {
	return &StaticFetcher{
		backends: backendListToMap(staticAddrs),
	}
}

func (sf *StaticFetcher) GetBackendList(context.Context) (map[string]*BackendInfo, error) {
	return sf.backends, nil
}

func backendListToMap(addrs []string) map[string]*BackendInfo {
	backends := make(map[string]*BackendInfo, len(addrs))
	for _, addr := range addrs {
		backends[addr] = &BackendInfo{Addr: addr}
	}
	return backends
}
