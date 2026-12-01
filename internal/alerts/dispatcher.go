package alerts

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/detector"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiDim    = "\033[2m"
	ansiRed    = "\033[31m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiCyan   = "\033[36m"
	ansiBgRed  = "\033[41;97m"
)

// Dispatcher formats and delivers findings to stdout, JSONL audit logs, and optional webhooks.
type Dispatcher struct {
	mu         sync.Mutex
	out        io.Writer
	logFile    *os.File
	webhookURL string
	httpClient *http.Client
	jsonStdout bool
}

// NewDispatcher creates a multi-sink alert dispatcher.
func NewDispatcher(auditLogPath, webhookURL string, jsonStdout bool) (*Dispatcher, error) {
	d := &Dispatcher{
		out:        os.Stdout,
		webhookURL: strings.TrimSpace(webhookURL),
		httpClient: &http.Client{Timeout: 5 * time.Second},
		jsonStdout: jsonStdout,
	}

	if strings.TrimSpace(auditLogPath) != "" {
		dir := filepath.Dir(auditLogPath)
		if err := os.MkdirAll(dir, 0o750); err != nil {
			// Non-fatal fallback: skip file logging if path is unwritable (e.g. non-root demo)
			fmt.Fprintf(os.Stderr, "[!] Warning: cannot create audit log directory %q (%v); file logging disabled\n", dir, err)
		} else {
			f, err := os.OpenFile(auditLogPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
			if err != nil {
				fmt.Fprintf(os.Stderr, "[!] Warning: cannot open audit log %q (%v); file logging disabled\n", auditLogPath, err)
			} else {
				d.logFile = f
			}
		}
	}

	return d, nil
}

// Emit outputs a finding to all configured sinks.
func (d *Dispatcher) Emit(f *detector.Finding) {
	if f == nil {
		return
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	if d.jsonStdout {
		if raw, err := json.Marshal(f); err == nil {
			fmt.Fprintln(d.out, string(raw))
		}
	} else {
		d.printPretty(f)
	}

	if d.logFile != nil {
		if raw, err := json.Marshal(f); err == nil {
			_, _ = d.logFile.Write(append(raw, '\n'))
		}
	}

	if d.webhookURL != "" && (f.Severity == "HIGH" || f.Severity == "CRITICAL") {
		go d.sendWebhook(f)
	}
}

func (d *Dispatcher) printPretty(f *detector.Finding) {
	ts := f.Timestamp.Format("15:04:05.000")
	actionBadge := formatActionBadge(f.Action)
	sevColor := severityColor(f.Severity)

	fmt.Fprintf(d.out, "%s%s%s %s %s[%s]%s %s(%s | Risk %d/100)%s\n",
		ansiDim, ts, ansiReset,
		actionBadge,
		sevColor, f.Severity, ansiReset,
		ansiBold, f.RuleID, f.RiskScore, ansiReset,
	)
	fmt.Fprintf(d.out, "  %sEvent:%s    %s\n", ansiCyan, ansiReset, f.Summary)
	fmt.Fprintf(d.out, "  %sProcess:%s  comm=%s pid=%d ppid=%d uid=%d root_agent=%d\n",
		ansiCyan, ansiReset,
		f.Event.Comm, f.Event.PID, f.Event.PPID, f.Event.UID, f.Event.RootAgentPID,
	)
	if f.ProcessInfo.Cmdline != "" {
		fmt.Fprintf(d.out, "  %sCmdline:%s  %s\n", ansiCyan, ansiReset, f.ProcessInfo.Cmdline)
	}
	if len(f.ProcessInfo.Lineage) > 0 {
		fmt.Fprintf(d.out, "  %sLineage:%s  %s\n", ansiCyan, ansiReset, strings.Join(f.ProcessInfo.Lineage, " <- "))
	}
	if len(f.Indicators) > 0 {
		fmt.Fprintf(d.out, "  %sSignals:%s  %s\n", ansiCyan, ansiReset, strings.Join(f.Indicators, ", "))
	}
	fmt.Fprintln(d.out)
}

func formatActionBadge(action string) string {
	switch action {
	case "KILLED":
		return ansiBgRed + " KILLED  " + ansiReset
	case "BLOCKED":
		return ansiRed + ansiBold + "[BLOCKED]" + ansiReset
	case "ALERT":
		return ansiYellow + ansiBold + "[ ALERT ]" + ansiReset
	default:
		return ansiGreen + "[ AUDIT ]" + ansiReset
	}
}

func severityColor(sev string) string {
	switch sev {
	case "CRITICAL":
		return ansiRed + ansiBold
	case "HIGH":
		return ansiYellow + ansiBold
	case "MEDIUM":
		return ansiCyan
	default:
		return ansiGreen
	}
}

func (d *Dispatcher) sendWebhook(f *detector.Finding) {
	payload := map[string]any{
		"text": fmt.Sprintf("[Aegis eBPF Shield] %s | %s (%s) | Risk %d/100 | %s",
			f.Action, f.Severity, f.RuleID, f.RiskScore, f.Summary),
		"finding": f,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, d.webhookURL, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.httpClient.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

// Close flushes and closes the audit log file.
func (d *Dispatcher) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.logFile != nil {
		return d.logFile.Close()
	}
	return nil
}

// StartMetricsServer serves /health and /metrics (Prometheus text + JSON) for observability.
func StartMetricsServer(ctx context.Context, addr string, statsFn func() detector.Stats, mode string, lsmActive bool) {
	if strings.TrimSpace(addr) == "" {
		return
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     "ok",
			"mode":       mode,
			"lsm_active": lsmActive,
			"stats":      statsFn(),
		})
	})

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		st := statsFn()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(w, "# HELP aegis_events_total Total kernel security events evaluated.\n")
		fmt.Fprintf(w, "# TYPE aegis_events_total counter\n")
		fmt.Fprintf(w, "aegis_events_total %d\n", st.TotalEvents)
		fmt.Fprintf(w, "# HELP aegis_alerts_total Total security findings emitted.\n")
		fmt.Fprintf(w, "# TYPE aegis_alerts_total counter\n")
		fmt.Fprintf(w, "aegis_alerts_total %d\n", st.TotalAlerts)
		fmt.Fprintf(w, "# HELP aegis_blocked_total Total malicious operations synchronously blocked.\n")
		fmt.Fprintf(w, "# TYPE aegis_blocked_total counter\n")
		fmt.Fprintf(w, "aegis_blocked_total %d\n", st.TotalBlocked)
		fmt.Fprintf(w, "# HELP aegis_killed_total Total rogue processes terminated.\n")
		fmt.Fprintf(w, "# TYPE aegis_killed_total counter\n")
		fmt.Fprintf(w, "aegis_killed_total %d\n", st.TotalKilled)
		fmt.Fprintf(w, "# HELP aegis_tracked_process_trees Active process trees monitored.\n")
		fmt.Fprintf(w, "# TYPE aegis_tracked_process_trees gauge\n")
		fmt.Fprintf(w, "aegis_tracked_process_trees %d\n", st.TrackedTrees)
	})

	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()

	go func() {
		_ = srv.ListenAndServe()
	}()
}
