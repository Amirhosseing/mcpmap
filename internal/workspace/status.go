package workspace

import (
	"fmt"

	"github.com/Amirhosseing/mcpmap/internal/inventory"
	"github.com/Amirhosseing/mcpmap/internal/probe"
	"github.com/Amirhosseing/mcpmap/internal/scope"
)

// Statuses computes read-only status for every engagement in the workspace.
// It never writes files and never performs network requests. Scope files are
// validated against the current time (authorization expiry is enforced).
func (w *Workspace) Statuses() []Status {
	out := make([]Status, 0, len(w.Engagements))
	for _, e := range w.Engagements {
		out = append(out, w.statusOf(e))
	}
	return out
}

func (w *Workspace) statusOf(e Engagement) Status {
	st := Status{Engagement: e}
	if p, err := w.Resolve(e.ScopeFile); err == nil && p != "" {
		if sc, serr := scope.Load(p); serr != nil {
			st.ScopeError = serr.Error()
		} else {
			st.ScopeValid = true
			st.ActiveProbing = sc.ActiveProbing
			st.EngagementLabel = sc.Engagement
		}
	} else if err != nil {
		st.ScopeError = err.Error()
	} else {
		st.ScopeError = "no scope file registered"
	}
	if p, err := w.EngagementInventoryPath(e); err == nil && p != "" {
		inv, ierr := inventory.Load(p)
		if ierr != nil {
			st.Warnings = append(st.Warnings, fmt.Sprintf("inventory unreadable: %v", ierr))
		} else {
			st.InventoryExists = true
			st.Assets = len(inv.Assets)
			st.GeneratedAt = inv.GeneratedAt
			for _, a := range inv.Assets {
				if a.State == inventory.StateReachable {
					st.Reachable++
				}
			}
		}
	} else if err != nil {
		st.Warnings = append(st.Warnings, err.Error())
	}
	if e.AuditLogFile != "" {
		if p, err := w.Resolve(e.AuditLogFile); err == nil && p != "" {
			if res, verr := probe.VerifyAuditFile(p, "", -1); verr != nil {
				st.Warnings = append(st.Warnings, fmt.Sprintf("audit log unreadable: %v", verr))
			} else {
				st.AuditEntries = res.Entries
				st.AuditValid = res.OK
				st.AuditHead = res.Head
				if !res.OK {
					st.Warnings = append(st.Warnings, "audit log verification failed: "+res.BreakString())
				}
			}
		}
	}
	return st
}
