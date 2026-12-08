package main

import (
	"fmt"
	"runtime"
	"strings"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/takeover"
	"github.com/NubleX/ID-Spoofer/idspoof/internal/ui"
	"github.com/spf13/cobra"
)

var takeoverCmd = &cobra.Command{
	Use:   "takeover",
	Short: "Switch off everything else that sets the MAC, hostname or TCP fingerprint (Linux)",
	Long: `Finds services, sysctl files, saved networks and old scripts that also set the
MAC address, hostname or TCP fingerprint, saves a backup and switches them off,
so ID-Spoofer is the only owner.

  idspoof takeover --check   list them, change nothing
  idspoof takeover           list them, ask, then switch them off
  idspoof takeover --undo    put everything back

The current network connection stays up; a changed saved network takes effect
the next time it connects.`,
	Args:         cobra.NoArgs,
	SilenceUsage: true,
	RunE:         runTakeover,
}

var takeoverOpts struct {
	check, undo, afterUpdate bool
}

func init() {
	f := takeoverCmd.Flags()
	f.BoolVar(&takeoverOpts.check, "check", false, "List competing components and change nothing")
	f.BoolVar(&takeoverOpts.undo, "undo", false, "Put back everything an earlier takeover switched off")
	f.BoolVar(&takeoverOpts.afterUpdate, "after-update", false, "Used by the package manager hook: speak only if something came back")
	f.MarkHidden("after-update")
	takeoverCmd.MarkFlagsMutuallyExclusive("check", "undo", "after-update")
	rootCmd.AddCommand(takeoverCmd)
}

func takeoverStore() takeover.Store {
	p, _ := stateM.Get("PERSONA_TYPE")
	return takeover.Store{Dir: takeover.DefaultDir, Sys: takeover.Host(), PersonaActive: p != ""}
}

// competitors lists what else controls this machine's identity.
func competitors() []takeover.Finding {
	if runtime.GOOS != "linux" {
		return nil
	}
	return takeover.Host().Scan()
}

func printFindings(list []takeover.Finding) {
	for _, f := range list {
		mark := ui.Yellow("active  ")
		if !f.Active {
			mark = "inactive"
		}
		fmt.Printf("  %s  %-12s %s\n            %s\n            %s\n", mark, strings.Join(f.Controls, "+"), ui.Bold(f.Name), f.Detail, f.Path)
	}
}

func runTakeover(cmd *cobra.Command, args []string) error {
	if runtime.GOOS != "linux" {
		return fmt.Errorf("takeover is only needed and only available on Linux")
	}
	st := takeoverStore()
	if takeoverOpts.undo {
		return undoTakeover(st)
	}
	found := st.Sys.Scan()

	if takeoverOpts.afterUpdate {
		if done, _ := st.Changes(); len(done) > 0 {
			if act := takeover.Active(found); len(act) > 0 {
				fmt.Println("idspoof: after this update something else controls your identity again:")
				printFindings(act)
				fmt.Println("  run: sudo idspoof takeover")
			}
		}
		return nil
	}
	if len(found) == 0 {
		fmt.Println("Nothing else sets the MAC, hostname or TCP fingerprint.")
		return nil
	}
	fmt.Printf("%d components compete with ID-Spoofer, %d of them active:\n", len(found), len(takeover.Active(found)))
	printFindings(found)
	if takeoverOpts.check {
		return nil
	}
	if !ui.Confirm("Back these up and switch them off?", cfg.Quiet) {
		fmt.Println("Cancelled.")
		return nil
	}
	res, err := st.Apply(found)
	if err != nil {
		return err
	}
	failed := 0
	for _, r := range res {
		if r.Err != nil {
			failed++
			fmt.Printf("  %s %s: %v\n", ui.Red("FAIL"), r.Finding.Name, r.Err)
			continue
		}
		logger.Info("took over", "kind", r.Finding.Kind, "name", r.Finding.Name)
		fmt.Printf("  %s %s\n", ui.Green("off "), r.Finding.Name)
	}
	fmt.Println("Undo with: sudo idspoof takeover --undo")
	if failed > 0 {
		return fmt.Errorf("%d of %d could not be switched off", failed, len(res))
	}
	return nil
}

func undoTakeover(st takeover.Store) error {
	res, err := st.Undo()
	if err != nil {
		return err
	}
	if len(res) == 0 {
		fmt.Println("Nothing to undo.")
		return nil
	}
	failed := 0
	for _, r := range res {
		if r.Err != nil {
			failed++
			fmt.Printf("  %s %s: %v\n", ui.Red("FAIL"), r.Change.Name, r.Err)
			continue
		}
		logger.Info("takeover undone", "kind", r.Change.Kind, "name", r.Change.Name)
		fmt.Printf("  %s %s\n", ui.Green("back"), r.Change.Name)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d could not be put back and stay recorded", failed, len(res))
	}
	return nil
}
