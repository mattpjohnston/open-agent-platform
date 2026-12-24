//go:build !unix

package pairclient

func isConnRefusedErr(_ error) bool {
	return false
}
