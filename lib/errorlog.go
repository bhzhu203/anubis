package lib

import (
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"runtime/debug"
)

const (
	panicStackInitialSize = 1 << 20
	panicStackMaxSize     = 8 << 20
)

func requestErrorAttrs(r *http.Request) []any {
	host := r.Host
	if host == "" {
		host = r.Header.Get("X-Forwarded-Host")
	}

	asn, asnDesc := asnFromContext(r.Context())

	return []any{
		"host", host,
		"method", r.Method,
		"path", r.URL.Path,
		"query", r.URL.RawQuery,
		"proto", r.Proto,
		"remote_addr", r.RemoteAddr,
		"x_real_ip", r.Header.Get("X-Real-IP"),
		"x_forwarded_for", r.Header.Get("X-Forwarded-For"),
		"user_agent", r.UserAgent(),
		"referer", r.Referer(),
		"challenge_id", r.URL.Query().Get("id"),
		"asn", asn,
		"asn_description", asnDesc,
	}
}

func (s *Server) errorLogger() *slog.Logger {
	if s.policy == nil {
		return nil
	}
	return s.policy.ErrorLog
}

// logServerError writes a detailed entry to the dedicated error log for a
// response with a 5xx status. It is a no-op unless errorLog is configured.
func (s *Server) logServerError(r *http.Request, status int, msg, code string, cause error) {
	lg := s.errorLogger()
	if lg == nil {
		return
	}

	attrs := append(requestErrorAttrs(r), "status", status, "message", msg)
	if code != "" {
		attrs = append(attrs, "code", code)
	}
	if cause != nil {
		attrs = append(attrs, "err", cause)
	}
	if s.policy.ErrorLogConfig.GetIncludeStack() {
		attrs = append(attrs, "stack", string(debug.Stack()))
	}

	lg.Error("server error response", attrs...)
}

// logPanic writes a detailed entry to the dedicated error log for a recovered
// panic, including the full goroutine dump when stack capture is enabled. The
// caller is expected to re-panic so net/http keeps its usual behavior.
func (s *Server) logPanic(r *http.Request, v any) {
	lg := s.errorLogger()
	if lg == nil {
		return
	}

	attrs := append(requestErrorAttrs(r), "panic", fmt.Sprint(v))
	if s.policy.ErrorLogConfig.GetIncludeStack() {
		attrs = append(attrs, "stack", string(debug.Stack()))

		buf := make([]byte, panicStackInitialSize)
		n := runtime.Stack(buf, true)
		for n == len(buf) && len(buf) < panicStackMaxSize {
			buf = make([]byte, len(buf)*2)
			n = runtime.Stack(buf, true)
		}
		attrs = append(attrs, "goroutines", string(buf[:n]))
	}

	lg.Error("panic recovered", attrs...)
}
