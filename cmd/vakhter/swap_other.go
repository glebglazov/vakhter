//go:build !darwin

package main

import "errors"

func swapFolders(_, _ string) error { return errors.New("only a Mac has the Mac app") }
