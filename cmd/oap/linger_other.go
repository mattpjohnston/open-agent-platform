//go:build !linux

package main

func checkSystemdLingerStatus() (enabled bool, warning string) {
	return true, ""
}
