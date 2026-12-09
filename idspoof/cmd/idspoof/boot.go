package main

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/NubleX/ID-Spoofer/idspoof/internal/boot"
)

var bootPersona string

func init() {
	c := &cobra.Command{
		Use:   "boot",
		Short: "Choose whether this machine gets a new identity at every start",
		Long: `At every start, before the network comes up, ID-Spoofer can give this machine a
new host name, new MAC addresses and the network behaviour of another system.

  idspoof boot             show what happens at the next start
  idspoof boot on          switch it on
  idspoof boot off         switch it off

On Linux it is on by default and leaves nothing behind: after "boot off" and a
restart the machine is itself again. If a start ever goes wrong, add
idspoof.disable=1 to the kernel command line in the boot menu.
On macOS and Windows it is off by default; "restore" puts the name back.`,
		Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error { return bootStatus() },
	}
	on := &cobra.Command{Use: "on", Short: "New identity at every start", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error { return bootSwitch(true) }}
	on.Flags().StringVar(&bootPersona, "persona", "", "windows, macos, linux, ios or android")
	off := &cobra.Command{Use: "off", Short: "Leave this machine alone", Args: cobra.NoArgs, SilenceUsage: true, RunE: func(*cobra.Command, []string) error { return bootSwitch(false) }}
	c.AddCommand(on, off)
	rootCmd.AddCommand(c)
}

func bootStatus() error {
	bc, isDefault, err := boot.LoadOrDefault(bootConfigPath)
	if err != nil {
		return err
	}
	fmt.Printf("At the next start: %s\n", bc.Summary())
	if isDefault && bc.Enabled() {
		fmt.Println("This is the default. Switch it off with: sudo idspoof boot off")
	}
	return nil
}

func bootSwitch(on bool) error {
	bc, _, err := boot.LoadOrDefault(bootConfigPath)
	if err != nil {
		return err
	}
	if !on {
		bc.Switch = "false"
		if err := boot.Save(bootConfigPath, bc); err != nil {
			return err
		}
		if err := removeBoot(); err != nil {
			return err
		}
		logger.Info("boot identity switched off")
		fmt.Println("Off. Restart to be rid of the current identity.")
		if runtime.GOOS != "linux" {
			fmt.Println("`idspoof restore` puts the host name back.")
		}
		return nil
	}
	bc.Switch = ""
	if bootPersona != "" {
		bc.Persona = bootPersona
	}
	if !bc.Hostname && !bc.MAC && bc.Persona == "" {
		bc.Persona = "windows"
	}
	bc.Hostname, bc.MAC = true, true
	if err := boot.Save(bootConfigPath, bc); err != nil {
		return err
	}
	if err := installBoot(); err != nil {
		return err
	}
	logger.Info("boot identity switched on", "profile", bc.Summary())
	fmt.Printf("On. From the next start: %s\n", bc.Summary())
	return nil
}
