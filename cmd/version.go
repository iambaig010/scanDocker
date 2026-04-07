package cmd

import (
	"fmt"

	"github.com/spf13/cobra"
)

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print dockerscanner version",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Println("dockerscanner v1.0.0")
		fmt.Println("Checks: CVE (OSV.dev + NVD) · Secrets (20+ patterns) · Supply Chain · CIS Benchmark v1.6 · Runtime Config")
		fmt.Println("Output: terminal · JSON · SARIF 2.1.0")
	},
}

func init() {
	rootCmd.AddCommand(versionCmd)
}
