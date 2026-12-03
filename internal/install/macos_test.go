//go:build darwin

package install

import "testing"

// Without root dscl may read but not delete, so a delete that runs fails.
// A user that does not exist must need no delete at all.
func TestDeleteUserOfAMissingUserDeletesNothing(t *testing.T) {
	if err := (MacOS{}).DeleteUser("_vakhter_no_such_user"); err != nil {
		t.Fatal(err)
	}
}
