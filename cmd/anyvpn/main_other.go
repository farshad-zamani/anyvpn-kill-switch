//go:build !windows

package main

import "fmt"

func main() {
	fmt.Println("This is the Windows program. For Linux and macOS build ./cmd/anyvpn-unix.")
}
