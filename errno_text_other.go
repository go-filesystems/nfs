//go:build !plan9

package nfs

import (
	"errors"
	"syscall"
)

// errnoText is the text of the errno inside err, and whether there is one. An
// error that carries an errno is classified by that errno alone: the words
// around it (a path, a name a client chose) never reach the table.
func errnoText(err error) (string, bool) {
	var en syscall.Errno
	if errors.As(err, &en) {
		return en.Error(), true
	}
	return "", false
}
