//go:build !unix

package sandbox

import "io/fs"

func isOwnedByCurrentUser(_ fs.FileInfo) bool {
	return true
}
