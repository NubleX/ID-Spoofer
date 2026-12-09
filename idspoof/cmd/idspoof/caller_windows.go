package main

import "os/exec"

func callerHomeDir() string { return "" }

func asCaller(*exec.Cmd) {}

func ownSession(*exec.Cmd) {}
