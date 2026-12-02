//go:build linux && amd64

package main

import (
	"fmt"
	"os"

	"gosung/internal/inert"
)

func main() {
	if len(os.Args) != 1 {
		fmt.Fprintln(os.Stderr, "inert role accepts no arguments")
		os.Exit(126)
	}
	status, err := inert.RuntimeStatus(271820107, 271820106)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(126)
	}
	fmt.Print(status)
}
