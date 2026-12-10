package security

// CheckInvariant validates a host-side runtime invariant fail-closed with a value-free error.
func CheckInvariant(cond bool, reason string) error {
	if cond {
		return nil
	}
	if reason == "" {
		reason = "runtime invariant violated"
	}
	return InvalidInputError(reason)
}
