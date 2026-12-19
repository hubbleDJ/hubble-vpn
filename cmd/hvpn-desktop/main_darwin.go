package main

import (
	"hvpn/internal/desktop"
	"hvpn/internal/nearby"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "nearby" {
		nearby.Run(os.Stdin, os.Stdout)
		return
	}
	if desktop.Run() != nil {
		os.Exit(1)
	}
}
