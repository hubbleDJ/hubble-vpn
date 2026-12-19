//go:build !linux

package main

import "hvpn/core"

func receive(string) (tun, error) { return tun{}, core.ErrBinding }
