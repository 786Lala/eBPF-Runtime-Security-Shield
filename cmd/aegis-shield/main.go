package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/alerts"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/config"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/detector"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/ebpf"
	"github.com/786Lala/eBPF-Runtime-Security-Shield/internal/simulator"
)

const version = "1.0.0"

func main() {
	var (
		configPath = flag.String("config", "configs/policy.yaml", "Path to YAML security policy file")
		modeFlag   = flag.String("mode", "", "Override enforcement mode: audit | enforce | kill")
		bpfObjFlag = flag.String("bpf-obj", "", "Override path to compiled shield.bpf.o ELF object")
		auditLog   = flag.String("audit-log", "", "Override JSONL audit log path")
		metrics    = flag.String("metrics", "", "Override Prometheus/health HTTP listen address")
		jsonOut    = flag.Bool("json", false, "Emit structured JSON findings to stdout")
		simulate   = flag.Bool("simulate", false, "Run safe local attack simulation (no root/kernel hooks needed)")
		showVer    = flag.Bool("version", false, "Print version and exit")
	)
	flag.Parse()

	if *showVer {
		fmt.Printf("aegis-shield v%s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	}

	pol, err := config.Load(*configPath)
	if err != nil {
		// If default policy file isn't found in CWD, fall back cleanly when running --simulate
		if *simulate && os.IsNotExist(err) {
			pol = config.DefaultPolicy()
		} else {
			fmt.Fprintf(os.Stderr, "Error loading policy: %v\n", err)
			os.Exit(1)
		}
	}

	if *modeFlag != "" {
		pol.Mode = *modeFlag
	}
	if *bpfObjFlag != "" {
		pol.BPFObject = *bpfObjFlag
	}
	if *auditLog != "" {
		pol.AuditLog = *auditLog
	}
	if *metrics != "" {
		pol.MetricsAddr = *metrics
	}
	if err := pol.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "Invalid configuration: %v\n", err)
		os.Exit(1)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Disable /var/log default write during unprivileged --simulate unless explicitly passed
	logPath := pol.AuditLog
	if *simulate && *auditLog == "" {
		logPath = ""
	}

	dispatcher, err := alerts.NewDispatcher(logPath, pol.WebhookURL, *jsonOut)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error initializing alert dispatcher: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = dispatcher.Close() }()

	if *simulate {
		printBanner(pol.Mode, false, true, pol)
		eng := detector.NewEngine(pol, nil)
		if err := simulator.Run(ctx, pol.Mode, func(ev ebpf.Event) {
			if finding := eng.Evaluate(ev); finding != nil {
				dispatcher.Emit(finding)
			}
		}); err != nil {
			fmt.Fprintf(os.Stderr, "Simulation error: %v\n", err)
			os.Exit(1)
		}
		printSummary(eng.Stats())
		return
	}

	// Live Linux eBPF Kernel Shield Mode
	shield, err := ebpf.LoadShield(pol)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n[ERROR] Failed to initialize eBPF kernel shield:\n  %v\n\n", err)
		fmt.Fprintf(os.Stderr, "Tip: Ensure you are on Linux 5.8+ with BTF, ran `make all`, and started with `sudo`.\n")
		fmt.Fprintf(os.Stderr, "     To test the behavioral engine safely without root/eBPF, run with `--simulate`.\n")
		os.Exit(1)
	}
	defer func() { _ = shield.Close() }()

	eng := detector.NewEngine(pol, shield)
	alerts.StartMetricsServer(ctx, pol.MetricsAddr, eng.Stats, pol.Mode, shield.LSMActive())
	printBanner(pol.Mode, shield.LSMActive(), false, pol)

	if err := shield.Run(ctx, func(ev ebpf.Event) {
		if finding := eng.Evaluate(ev); finding != nil {
			dispatcher.Emit(finding)
		}
	}); err != nil {
		fmt.Fprintf(os.Stderr, "Runtime error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n[*] Shutting down Aegis eBPF Shield cleanly...")
	printSummary(eng.Stats())
}

func printBanner(mode string, lsmActive, sim bool, pol *config.Policy) {
	fmt.Println("=============================================================================")
	fmt.Printf("  AEGIS eBPF RUNTIME SECURITY SHIELD & ROGUE-AGENT MONITOR  (v%s)\n", version)
	fmt.Println("=============================================================================")
	if sim {
		fmt.Printf("  Engine Mode : SIMULATION (Safe Dry-Run | Policy Mode: %s)\n", mode)
	} else if lsmActive {
		fmt.Printf("  Engine Mode : LIVE KERNEL BPF LSM (Synchronous -EPERM Blocking | Mode: %s)\n", mode)
	} else {
		fmt.Printf("  Engine Mode : LIVE KERNEL TRACEPOINT FALLBACK (SIGKILL/Audit | Mode: %s)\n", mode)
		fmt.Println("  Note        : BPF LSM not active in /sys/kernel/security/lsm.")
		fmt.Println("                Enable `lsm=...,bpf` in GRUB for synchronous pre-syscall blocking.")
	}
	fmt.Printf("  Protected   : %d secret files | %d secret dirs | %d AI agent profiles\n",
		len(pol.SensitiveFiles), len(pol.SensitiveDirs), len(pol.AIAgents.Comms))
	if !sim && pol.MetricsAddr != "" {
		fmt.Printf("  Telemetry   : http://%s/health  |  http://%s/metrics\n", pol.MetricsAddr, pol.MetricsAddr)
	}
	fmt.Println("=============================================================================")
	fmt.Println()
}

func printSummary(st detector.Stats) {
	fmt.Printf("\n[Summary] Events=%d | Alerts=%d | Blocked=%d | Killed=%d | TrackedTrees=%d\n",
		st.TotalEvents, st.TotalAlerts, st.TotalBlocked, st.TotalKilled, st.TrackedTrees)
}
