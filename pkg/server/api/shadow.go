// Copyright 2026 PingCAP, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/pingcap/tiproxy/pkg/proxy/backend"
)

// ShadowStatusProvider exposes live shadow-read status and per-category coverage counters.
type ShadowStatusProvider interface {
	StatusSnapshot() backend.ShadowStatusSnapshot
}

func (h *Server) registerShadow(group *gin.RouterGroup) {
	group.GET("/status", h.ShadowStatus)
}

func (h *Server) ShadowStatus(c *gin.Context) {
	if h.mgr.Shadow == nil {
		c.JSON(http.StatusOK, backend.ShadowStatusSnapshot{})
		return
	}
	c.JSON(http.StatusOK, h.mgr.Shadow.StatusSnapshot())
}
