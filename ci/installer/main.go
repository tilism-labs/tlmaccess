// Command installer prints the installer of release VERSION under the pinned release key, for ci/release.sh.
package main

import (
	"fmt"
	"os"

	"github.com/tilism-labs/tlmaccess/packaging"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: installer VERSION")
		os.Exit(2)
	}
	out, err := packaging.Installer(packaging.ReleasePub(), os.Args[1], packaging.InstallerBase)
	if err == nil {
		_, err = os.Stdout.Write(out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "installer:", err)
		os.Exit(1)
	}
}
