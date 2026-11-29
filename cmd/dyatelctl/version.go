package main

import (
	"fmt"
	"runtime"

	"github.com/spf13/cobra"
)

// version is stamped at build time (-ldflags "-X main.version=vX.Y.Z");
// "dev" marks a local build so operators never mistake one for a release.
var version = "dev"

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the client version and platform",
	Args:  cobra.NoArgs,
	RunE: func(cmd *cobra.Command, args []string) error {
		if jsonMode(cmd) {
			fmt.Fprintf(cmd.OutOrStdout(), `{"version":%q,"os":%q,"arch":%q}`+"\n",
				version, runtime.GOOS, runtime.GOARCH)
			return nil
		}
		fmt.Fprintf(cmd.OutOrStdout(), "dyatelctl %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return nil
	},
}

func init() {
	rootCmd.Version = version
	// `--version` prints the same one-liner cobra would, but every release
	// artifact must answer to `dyatelctl version` too: scripts parse it.
	rootCmd.AddCommand(versionCmd)
}
