package proof

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"time"
)

// Approver is an approver device: the tailnet address that the approval page
// takes a proof from. Any passkey of the gateway may sign from it. The person
// at the CLI confirmed the address when the device was added.
type Approver struct {
	Name  string     `json:"name"`
	From  netip.Addr `json:"from"`
	Added time.Time  `json:"added"`
}

// Approvers is the file of approver devices (state/approvers.json). Like the
// keys file, only the gateway writes it, and each change is one rename.
type Approvers struct{ path string }

func OpenApprovers(path string) *Approvers { return &Approvers{path: path} }

// Load returns the approver devices. A missing file means none.
func (a *Approvers) Load() ([]Approver, error) {
	data, err := os.ReadFile(a.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Approver
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("parse approvers file %s: %w", a.path, err)
	}
	return out, nil
}

// Has says whether from is the address of an approver device.
func (a *Approvers) Has(from netip.Addr) (bool, error) {
	list, err := a.Load()
	return slices.ContainsFunc(list, func(d Approver) bool { return d.From == from }), err
}

// Add keeps a new approver device. A name or an address that is there
// already is an error.
func (a *Approvers) Add(d Approver) error {
	list, err := a.Load()
	if err != nil {
		return err
	}
	for _, have := range list {
		if have.Name == d.Name {
			return fmt.Errorf("an approver device named %s exists already", d.Name)
		}
		if have.From == d.From {
			return fmt.Errorf("%s is the approver device %s already", d.From, have.Name)
		}
	}
	return writeJSON(a.path, append(list, d))
}

// Remove deletes the approver device with this name, and returns it.
func (a *Approvers) Remove(name string) (Approver, error) {
	list, err := a.Load()
	if err != nil {
		return Approver{}, err
	}
	i := slices.IndexFunc(list, func(d Approver) bool { return d.Name == name })
	if i < 0 {
		return Approver{}, fmt.Errorf("no approver device is named %s", name)
	}
	gone := list[i]
	return gone, writeJSON(a.path, slices.Delete(list, i, i+1))
}

// RemoveAll deletes every approver device and returns them.
func (a *Approvers) RemoveAll() ([]Approver, error) {
	list, err := a.Load()
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return list, writeJSON(a.path, []Approver{})
}

// MigrateApprovers moves the addresses out of a keys file of an older
// version, where each key kept the address that it was enrolled from. Each
// such address becomes an approver device named after its key. A key with no
// address could not approve; with approver devices, any key can, so the
// migration removes it and returns it for the audit log. The migration runs
// only while the approvers file is missing, and each step can run again after
// a stop.
func MigrateApprovers(keys *Keys, approvers *Approvers) (dropped []Key, err error) {
	if _, err := os.Stat(approvers.path); !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	data, err := os.ReadFile(keys.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	type oldKey struct {
		Key
		From netip.Addr `json:"from,omitzero"`
	}
	var old []oldKey
	if len(data) > 0 {
		if err := json.Unmarshal(data, &old); err != nil {
			return nil, fmt.Errorf("parse keys file %s: %w", keys.path, err)
		}
	}
	var kept []oldKey
	var devices []Approver
	for _, k := range old {
		if !k.From.IsValid() {
			dropped = append(dropped, k.Key)
			continue
		}
		kept = append(kept, k)
		if !slices.ContainsFunc(devices, func(d Approver) bool { return d.From == k.From }) {
			devices = append(devices, Approver{Name: uniqueName(devices, k.Name, k.From), From: k.From, Added: k.Added})
		}
	}
	// The keys with no address go first: if the approvers file came first, a
	// stop between the two writes would leave them able to approve.
	if len(dropped) > 0 {
		if err := writeJSON(keys.path, kept); err != nil {
			return nil, err
		}
	}
	if err := writeJSON(approvers.path, append([]Approver{}, devices...)); err != nil {
		return nil, err
	}
	if len(kept) > 0 {
		plain := make([]Key, len(kept))
		for i, k := range kept {
			plain[i] = k.Key
		}
		return dropped, keys.write(plain)
	}
	return dropped, nil
}

// uniqueName is name, or the address when a device has that name already.
func uniqueName(devices []Approver, name string, from netip.Addr) string {
	if slices.ContainsFunc(devices, func(d Approver) bool { return d.Name == name }) {
		return from.String()
	}
	return name
}
