//go:build unix

// Package fileowner reads the owner uid of a file from its stat record. The signing client and the signing daemon
// both check owners, and they share this one reading of the record.
package fileowner

import (
	"io/fs"
	"syscall"
)

// Owner returns the owner uid recorded in info. ok is false when the record carries no Unix owner.
func Owner(info fs.FileInfo) (uid uint32, ok bool) {
	stat, isStat := info.Sys().(*syscall.Stat_t)
	if !isStat {
		return 0, false
	}
	return stat.Uid, true
}
