//go:build !linux

package main

func needsSELinuxSPCProxy() bool {
	return false
}
