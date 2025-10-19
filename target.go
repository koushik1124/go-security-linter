package main

import (
	"crypto/md5"
	"os/exec"
)

// linter:ignore next-line
var password = "supersecret123"
var tokens = "123456"

func example() {
	// linter:ignore next-line
	exec.Command("ls", "-la")
	// linter:ignore next-line
	_ = md5.New()
}
