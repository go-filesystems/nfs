package nfs

// errnoText: Plan 9's errors are strings and carry no errno, so the text of
// the error stays the only classifier there.
func errnoText(error) (string, bool) { return "", false }
