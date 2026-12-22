package main

import (
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	ch := make(chan os.Signal, 2)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGUSR1)
	_, _ = fmt.Fprintln(os.Stdout, "READY")
	sig := <-ch
	switch sig {
	case syscall.SIGINT:
		_, _ = fmt.Fprintln(os.Stdout, "GOT_SIGINT")
		os.Exit(77)
	case syscall.SIGUSR1:
		_, _ = fmt.Fprintln(os.Stdout, "GOT_SIGUSR1")
		os.Exit(79)
	default:
		_, _ = fmt.Fprintln(os.Stdout, "GOT_SIGTERM")
		os.Exit(88)
	}
}
