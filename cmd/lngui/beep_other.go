//go:build !windows

package main

import (
	"fmt"
	"time"
)

// beep на не-Windows просто звенит в терминале — нужно для отладки логики.
func beep(hz int, ms int) {
	go func() {
		fmt.Printf("\a")
		_ = hz
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}()
}

func foregroundTitle() string { return "" }
