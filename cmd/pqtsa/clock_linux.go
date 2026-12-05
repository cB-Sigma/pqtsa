package main

import (
	"errors"
	"fmt"
	"syscall"
)

var errClockUnsynced = errors.New("the clock is not synchronised")

// clockSynced asks the kernel whether NTP (chrony, systemd-timesyncd, ntpd)
// has synchronised the clock: adjtimex returns TIME_ERROR while it has not.
func clockSynced() error {
	var tx syscall.Timex
	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return fmt.Errorf("cannot read the clock status: %w (under systemd, ProtectClock= blocks it)", err)
	}
	if state == 5 { // TIME_ERROR
		return errClockUnsynced
	}
	return nil
}
