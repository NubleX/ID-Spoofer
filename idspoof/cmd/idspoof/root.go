package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/boot"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/config"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/logging"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/platform"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/spoofer"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/state"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/tunnel"
	"github.com/spf13/cobra"
)

var (
	cfg    config.Config
	logger *logging.Logger
	stateM state.Manager
	orch   *spoofer.Orchestrator
)

var rootCmd = &cobra.Command{
	Use:   "idspoof",
	Short: "ID-Spoofer: cross-platform identity spoofing toolkit",
	Long: `ID-Spoofer randomises MAC addresses, hostname, TCP/IP fingerprint,
and system hardware profile to support penetration testing and security assessments.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		// Skip privilege/state setup for version, help, and the rewriter
		// helper (it runs detached right after spawn and needs only root).
		if cmd.Name() == "version" || cmd.Name() == "help" || cmd.Name() == "__rewriter" || cmd.Annotations["bare"] != "" {
			return nil
		}
		if runtime.GOOS == "android" && !worksWithoutRoot(cmd) {
			return errors.New("on Android idspoof offers only `exit` and `vpn` in proxy mode")
		}
		rootless := false
		if err := platform.EnsurePrivileged(); err != nil {
			if !worksWithoutRoot(cmd) {
				return err
			}
			rootless = true
		}

		var err error
		logger, err = logging.New(cfg.Quiet, cfg.Debug, cfg.LogFile)
		if err != nil {
			return fmt.Errorf("initialising logger: %w", err)
		}

		stateDir := cfg.StateDir
		if stateDir == "" {
			stateDir = config.DefaultStateDir
			if rootless {
				if stateDir, err = userStateDir(); err != nil {
					return err
				}
			}
		}
		cfg.StateDir = stateDir
		tunnel.StateDir = stateDir
		stateM, err = state.NewFileState(stateDir)
		if err != nil {
			return fmt.Errorf("initialising state: %w", err)
		}

		plat, err := platform.DetectPlatform()
		if err != nil {
			return fmt.Errorf("detecting platform: %w", err)
		}

		orch = spoofer.New(plat, stateM, logger)
		return nil
	},
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.BoolVarP(&cfg.Quiet, "quiet", "q", false, "Suppress all non-error output")
	pf.BoolVar(&cfg.Debug, "debug", false, "Enable debug logging")
	pf.StringVar(&cfg.LogFile, "log", "", "Path to log file")
	pf.StringVar(&cfg.StateDir, "state-dir", "", "Override state directory (default: /var/log/idspoof)")
	pf.StringVar(&bootConfigPath, "boot-config", boot.DefaultPath, "Boot profile read by the daemon and written by the TUI")

	rootCmd.AddCommand(applyCmd)
	rootCmd.AddCommand(restoreCmd)
	rootCmd.AddCommand(serveCmd)
	rootCmd.AddCommand(statusCmd)
	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(menuCmd)
	rootCmd.AddCommand(daemonCmd)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(rewriterCmd)
}

// worksWithoutRoot reports whether a command, or the group it belongs to, can
// do something useful for an ordinary user.
func worksWithoutRoot(cmd *cobra.Command) bool {
	for ; cmd != nil; cmd = cmd.Parent() {
		if cmd.Annotations["rootless"] != "" {
			return true
		}
	}
	return false
}

// userStateDir is the state directory of an unprivileged user.
func userStateDir() (string, error) {
	d, err := os.UserConfigDir()
	return filepath.Join(d, "idspoof"), err
}

// printResults prints the result table to stdout.
func printResults(results []spoofer.Result) {
	fmt.Println()
	fmt.Println("===== OPERATION RESULTS =====")
	anyFailed := false
	for _, r := range results {
		status := "OK"
		if !r.Success {
			status = "FAIL"
			anyFailed = true
		}
		if r.Err != nil {
			fmt.Fprintf(os.Stderr, "  [%s] %-12s  %v\n", status, r.Operation, r.Err)
		} else {
			fmt.Printf("  [%s] %-12s  %s\n", status, r.Operation, r.Details)
		}
	}
	fmt.Println("=============================")
	if anyFailed {
		os.Exit(2)
	}
}
