package main

import (
	"fmt"
	"os"
	"strings"
)

const launchdFile = "/Library/LaunchDaemons/com.idarti.idspoof.plist"

// installBoot lets launchd start the daemon from the next boot on.
func installBoot() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if strings.ContainsAny(self, "<>&") {
		return fmt.Errorf("move ID-Spoofer to a path without special characters first: %s", self)
	}
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>com.idarti.idspoof</string>
<key>ProgramArguments</key><array><string>` + self + `</string><string>daemon</string></array>
<key>RunAtLoad</key><true/>
<key>StandardErrorPath</key><string>/var/log/idspoof-daemon.log</string>
</dict></plist>
`
	return os.WriteFile(launchdFile, []byte(plist), 0o644)
}

func removeBoot() error {
	if err := os.Remove(launchdFile); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func serveDaemon(run func(ctxDone) error) error { return untilSignal(run) }
