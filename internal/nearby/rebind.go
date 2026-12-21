package nearby

import (
	"errors"
	"os"
	"path/filepath"
)

// Neither error discloses the candidate key to the UI or the network.
type keyChange struct{ pin string }

func (keyChange) Error() string { return mismatch.Error() }
func (keyChange) Unwrap() error { return mismatch }

var retryPairing = errors.New("retry pairing")

func canReplace(dir, oldPin, newPin string) bool {
	_, old := trusted(dir, oldPin)
	_, current := trusted(dir, newPin)
	return old && validPin(newPin) && !current
}

func (p pipe) offerReplacement(dir, oldPin, candidate string) error {
	old, ok := trusted(dir, oldPin)
	if !ok || !canReplace(dir, oldPin, candidate) {
		return mismatch
	}
	if err := p.send(event{"event": "keyChanged", "name": old.Name}); err != nil {
		return err
	}
	var choice struct{ Rebind bool }
	if err := p.read(&choice); err != nil {
		return err
	}
	if !choice.Rebind || !canReplace(dir, oldPin, candidate) {
		return rejected
	}
	return nil
}

// Caller holds the peer lock. Commit only after both confirmations and
// receipt of the archive. Sync grants are keyed by pin and never migrated.
func replacePeer(dir, oldPin string, d device) error {
	if !canReplace(dir, oldPin, d.Pin) {
		return rejected
	}
	if err := remember(dir, d); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, "peer-"+oldPin)); err != nil {
		if rollback := os.Remove(filepath.Join(dir, "peer-"+d.Pin)); rollback != nil {
			return errors.Join(err, rollback)
		}
		return err
	}
	return nil
}
