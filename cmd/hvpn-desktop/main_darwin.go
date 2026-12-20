package main

import (
	"hvpn/internal/desktop"
	"hvpn/internal/links"
	"hvpn/internal/nearby"
	"os"
)

func main() {
	if len(os.Args) == 2 && os.Args[1] == "parse-source" {
		if links.ImportPipe(os.Stdin, os.Stdout) != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "nearby" {
		nearby.Run(os.Stdin, os.Stdout)
		return
	}
	if desktop.Run() != nil {
		os.Exit(1)
	}
}
