//go:build !linux

package main

import "errors"

var errClockUnsynced = errors.New("the clock is not synchronised")

func clockSynced() error { return errors.New("supported on Linux only") }
