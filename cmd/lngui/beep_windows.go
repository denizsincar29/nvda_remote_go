//go:build windows

package main

import (
	"syscall"
	"unsafe"
)

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	procBeep = kernel32.NewProc("Beep")

	user32      = syscall.NewLazyDLL("user32.dll")
	procForWin  = user32.NewProc("GetForegroundWindow")
	procWinText = user32.NewProc("GetWindowTextW")
)

// beep пикает частотой hz миллисекунд ms, в фоне: отсчёт не должен ждать.
func beep(hz int, ms int) {
	go procBeep.Call(uintptr(hz), uintptr(ms))
}

func foregroundTitle() string {
	h, _, _ := procForWin.Call()
	if h == 0 {
		return ""
	}
	buf := make([]uint16, 512)
	n, _, _ := procWinText.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}
