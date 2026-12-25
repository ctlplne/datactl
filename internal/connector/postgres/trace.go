package postgres

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// stmtTracer reports statement text to the session's observer.
type stmtTracer struct{ s *session }

func (t stmtTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if t.s.onStatement != nil {
		t.s.onStatement(d.SQL)
	}
	return ctx
}

func (stmtTracer) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}
