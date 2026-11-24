package server

import (
	"context"
	"log/slog"
	"time"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The audit log: sign-ins, changes to accounts and sharing. Each event is a JSON line on stdout and, for
// AUDIT_DAYS, a row in the database that the administration page lists.

func (s *Server) auditInfo(ctx context.Context, event string, args ...any) {
	s.audit(ctx, slog.LevelInfo, event, args...)
}

func (s *Server) auditWarn(ctx context.Context, event string, args ...any) {
	s.audit(ctx, slog.LevelWarn, event, args...)
}

func (s *Server) audit(ctx context.Context, level slog.Level, event string, args ...any) {
	// an event happened even when the client hangs up right after it
	ctx = context.WithoutCancel(ctx)
	record := slog.NewRecord(time.Now(), level, event, 0)
	record.Add(args...)
	if err := s.auditLines.Handler().Handle(ctx, record); err != nil {
		s.log.Warn("writing an audit event", "event", event, "error", err)
	}
	if s.cfg.AuditRetention == 0 {
		return
	}
	entry := store.AuditEntry{At: record.Time, Level: level.String(), Event: event}
	record.Attrs(func(a slog.Attr) bool {
		entry.Details = append(entry.Details, store.AuditDetail{Key: a.Key, Value: a.Value.String()})
		return true
	})
	if err := s.store.AddAudit(ctx, entry); err != nil {
		s.log.Warn("storing an audit event", "event", event, "error", err)
	}
	s.pruneAudit(ctx)
}

// pruneAudit deletes the events older than AUDIT_DAYS, at most once an hour.
func (s *Server) pruneAudit(ctx context.Context) {
	if !s.swept.once("audit", time.Hour) {
		return
	}
	if _, err := s.store.PruneAudit(ctx, s.auditSince()); err != nil {
		s.swept.forget("audit")
		s.log.Warn("deleting old audit events", "error", err)
	}
}

func (s *Server) auditSince() time.Time { return time.Now().Add(-s.cfg.AuditRetention) }
