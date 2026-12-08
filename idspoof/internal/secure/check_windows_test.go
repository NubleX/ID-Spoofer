package secure

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// checkPrivate fails if Everyone (WD), Users (BU) or Authenticated Users (AU)
// appear in the access list.
func checkPrivate(p string) error {
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	s := sd.String()
	for _, who := range []string{";WD)", ";BU)", ";AU)"} {
		if strings.Contains(s, who) {
			return fmt.Errorf("readable by others: %s", s)
		}
	}
	if !strings.Contains(s, ";BA)") {
		return fmt.Errorf("administrators missing: %s", s)
	}
	return nil
}
