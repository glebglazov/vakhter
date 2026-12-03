// Package install puts the gateway on its own system user, as steps that
// are safe to run again. Everything that touches the operating system goes
// through System, so tests run the steps against a temp folder and a fake.
package install

// User is the system user, and the group with the same name and number.
const User = "_vakhter"

// Label is the launchd label of the gateway daemon.
const Label = "dev.glebglazov.vakhter"

// System is the part of macOS that the install steps change. The files are
// not here: the steps write them under Layout.Root.
type System interface {
	// UserID says whether the user exists with all its records, and its uid.
	UserID(name string) (uid int, ok bool, err error)
	// CreateUser makes the user and the group of the same name. Install
	// passes the same number for both. A half-made user from an earlier run is replaced.
	CreateUser(name string, uid, gid int) error
	// FreeSystemID returns a number in 200..499 that no user has as uid and
	// no group has as gid.
	FreeSystemID() (int, error)
	// DeleteUser removes the user and the group. Missing ones are fine.
	DeleteUser(name string) error
	// Chown sets the owner of one path.
	Chown(path string, uid, gid int) error
	// ServiceLoaded says whether launchd has the service in the system domain.
	ServiceLoaded(label string) (bool, error)
	// Bootstrap loads the daemon in the plist file into the system domain.
	Bootstrap(plist string) error
	// Bootout stops the daemon and unloads it.
	Bootout(label string) error
	// AgentLoaded says whether launchd has the LaunchAgent in the owner's
	// graphical session, the gui/<uid> domain.
	AgentLoaded(uid int, label string) (bool, error)
	// BootstrapAgent loads the LaunchAgent in the plist file into the owner's
	// graphical session. It fails while that user has no session.
	BootstrapAgent(uid int, plist string) error
	// BootoutAgent stops the LaunchAgent in the owner's session and unloads it.
	BootoutAgent(uid int, label string) error
	// PortBusy says whether a process listens on the address.
	PortBusy(addr string) (bool, error)
}
