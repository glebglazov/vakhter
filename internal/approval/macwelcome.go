package approval

// MacWelcome tells a new Mac app which roster is the right one. A phone scanned
// the code in the window of that app, and the code has a one-time secret. The
// gateway of the Mac only carries the welcome: it has not the secret, so the
// check is between the two apps.
type MacWelcome struct {
	App    KeyID    `json:"app"`    // the read key of the Mac app
	Roster []Signed `json:"roster"` // every version, up to the one that adds the app
	Check  []byte   `json:"check"`
}
