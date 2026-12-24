//go:build !unix

package main

import (
	"errors"
	"os/exec"
)

// The mock environment runs the key node as a background process and talks
// to its Unix socket. Neither is there on other systems.

var errUnixOnly = errors.New("dvc-mock 은 리눅스와 macOS 에서만 키 노드를 띄울 수 있습니다")

func detach(*exec.Cmd)    {}
func alive(int) bool      { return false }
func terminate(int) error { return errUnixOnly }

func supported() error { return errUnixOnly }
