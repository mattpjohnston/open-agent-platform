//go:build !unix

package sandbox

import "os"

func openRegularNonBlocking(root *os.Root, rel string) (*os.File, error) {
	return root.Open(rel)
}
