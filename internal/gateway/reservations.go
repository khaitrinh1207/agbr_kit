// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0
package gateway

import "github.com/khaitrinh1207/agbr_kit/internal/auth"

// Canonical allow-list evaluated against the browser's actual effective mode.
func allowedModesHeader(key auth.KeyRecord) string {
	switch {
	case key.ModeAllowed("code") && key.ModeAllowed("classic"):
		return "code,classic"
	case key.ModeAllowed("code"):
		return "code"
	case key.ModeAllowed("classic"):
		return "classic"
	default:
		return "none"
	}
}

// These operations require s.mu exclusively held.
func (s *Server) reserveDirectLocked(key auth.KeyRecord) bool {
	if max := key.MaxDirectSessionsLimit(); max > 0 {
		n := s.pendingDirect[key.Kid]
		for _, sess := range s.directSessions {
			if sess.kid == key.Kid {
				n++
			}
		}
		if n >= max {
			return false
		}
	}
	if s.pendingDirect == nil {
		s.pendingDirect = make(map[string]int)
	}
	s.pendingDirect[key.Kid]++
	return true
}
func (s *Server) releaseDirectReservationLocked(kid string) {
	if s.pendingDirect[kid] <= 1 {
		delete(s.pendingDirect, kid)
		return
	}
	s.pendingDirect[kid]--
}
func (s *Server) reserveTunnelLocked(key auth.KeyRecord) bool {
	if max := key.MaxTunnelsLimit(); max > 0 {
		n := s.pendingTunnels[key.Kid]
		for _, tun := range s.tunnels {
			if tun.kid == key.Kid {
				n++
			}
		}
		for _, dt := range s.dormantTunnels {
			if dt.tun.kid == key.Kid {
				n++
			}
		}
		if n >= max {
			return false
		}
	}
	s.addTunnelReservationLocked(key.Kid)
	return true
}
func (s *Server) addTunnelReservationLocked(kid string) {
	if s.pendingTunnels == nil {
		s.pendingTunnels = make(map[string]int)
	}
	s.pendingTunnels[kid]++
}
func (s *Server) releaseTunnelReservationLocked(kid string) {
	if s.pendingTunnels[kid] <= 1 {
		delete(s.pendingTunnels, kid)
		return
	}
	s.pendingTunnels[kid]--
}
