package storage

import (
	"cmp"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"

	"golang.org/x/sys/unix"
)

const probeXattrName = "user.davd.probe"

// ProbeXattrSupport verifies that dataDir's filesystem supports user.* extended attributes
// via open file descriptors (Fsetxattr/Fgetxattr/Fremovexattr).
func ProbeXattrSupport(dataDir string) error {
	f, err := os.CreateTemp(dataDir, xattrProbePrefix+"*")
	if err != nil {
		return fmt.Errorf("create xattr probe file in %q: %w", dataDir, err)
	}
	probePath := f.Name()
	defer func() {
		_ = f.Close()
		_ = os.Remove(probePath)
	}()

	const want = "ok"
	if err := fsetxattrFile(f, probeXattrName, []byte(want)); err != nil {
		return fmt.Errorf("%w in %q: %w", ErrXattrUnsupported, dataDir, err)
	}
	got, err := fgetxattrFile(f, probeXattrName)
	if err != nil {
		return fmt.Errorf("%w in %q: readback failed: %w", ErrXattrUnsupported, dataDir, err)
	}
	if string(got) != want {
		return fmt.Errorf("%w in %q: probe mismatch (got %q, want %q)", ErrXattrUnsupported, dataDir, string(got), want)
	}
	if err := fremovexattrFile(f, probeXattrName); err != nil {
		return fmt.Errorf("%w in %q: remove failed: %w", ErrXattrUnsupported, dataDir, err)
	}
	return nil
}

type deadPropsEnvelope struct {
	Props []DeadProp `json:"p"`
}

// readDeadPropsFile reads the dead properties stored on f. An undecodable envelope is treated
// as empty (and logged) so one corrupt xattr never breaks PROPFIND; the next PROPPATCH replaces it.
func readDeadPropsFile(f *os.File, rel string) (map[xml.Name]DeadProp, error) {
	raw, err := fgetxattrFile(f, DeadPropXattrName)
	if err != nil {
		if isNoAttrErr(err) {
			return map[xml.Name]DeadProp{}, nil
		}
		return nil, fmt.Errorf("read dead properties xattr: %w", err)
	}
	if len(raw) == 0 {
		return map[xml.Name]DeadProp{}, nil
	}

	var env deadPropsEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		slog.Warn("dead_props_corrupt", "path", rel, "error", err)
		return map[xml.Name]DeadProp{}, nil
	}
	props := make(map[xml.Name]DeadProp, len(env.Props))
	for _, p := range env.Props {
		props[p.XMLName] = p
	}
	return props, nil
}

func writeDeadPropsFile(f *os.File, props map[xml.Name]DeadProp) error {
	if len(props) == 0 {
		if err := fremovexattrFile(f, DeadPropXattrName); err != nil && !isNoAttrErr(err) {
			return fmt.Errorf("remove empty dead properties xattr: %w", err)
		}
		return nil
	}

	list := make([]DeadProp, 0, len(props))
	for _, p := range props {
		list = append(list, p)
	}
	// Sort deterministically so serialized byte sizes are repeatable.
	slices.SortFunc(list, func(a, b DeadProp) int {
		return cmp.Or(
			cmp.Compare(a.XMLName.Space, b.XMLName.Space),
			cmp.Compare(a.XMLName.Local, b.XMLName.Local),
		)
	})

	encoded, err := json.Marshal(deadPropsEnvelope{Props: list})
	if err != nil {
		return fmt.Errorf("encode dead properties: %w", err)
	}
	if len(encoded) > MaxDeadPropsSize {
		return fmt.Errorf("%w (%d > %d bytes)", ErrDeadPropsTooLarge, len(encoded), MaxDeadPropsSize)
	}
	if err := fsetxattrFile(f, DeadPropXattrName, encoded); err != nil {
		if errors.Is(err, unix.ENOSPC) || errors.Is(err, unix.E2BIG) {
			return fmt.Errorf("%w: %w", ErrDeadPropsTooLarge, err)
		}
		return fmt.Errorf("write dead properties xattr: %w", err)
	}
	return nil
}

func fgetxattrFile(f *os.File, attr string) ([]byte, error) {
	rc, err := f.SyscallConn()
	if err != nil {
		return nil, err
	}
	var (
		data  []byte
		opErr error
	)
	if ctrlErr := rc.Control(func(fd uintptr) {
		// Fast path: 3 KiB cap + small slack fits in a single syscall.
		buf := make([]byte, MaxDeadPropsSize+512)
		n, err := unix.Fgetxattr(int(fd), attr, buf)
		if errors.Is(err, unix.ERANGE) {
			sz, szErr := unix.Fgetxattr(int(fd), attr, nil)
			if szErr != nil {
				opErr = szErr
				return
			}
			buf = make([]byte, sz)
			n, err = unix.Fgetxattr(int(fd), attr, buf)
		}
		if err != nil {
			opErr = err
			return
		}
		data = buf[:n]
	}); ctrlErr != nil {
		return nil, ctrlErr
	}
	return data, opErr
}

func fsetxattrFile(f *os.File, attr string, data []byte) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if ctrlErr := rc.Control(func(fd uintptr) {
		opErr = unix.Fsetxattr(int(fd), attr, data, 0)
	}); ctrlErr != nil {
		return ctrlErr
	}
	return opErr
}

func fremovexattrFile(f *os.File, attr string) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if ctrlErr := rc.Control(func(fd uintptr) {
		opErr = unix.Fremovexattr(int(fd), attr)
	}); ctrlErr != nil {
		return ctrlErr
	}
	return opErr
}
