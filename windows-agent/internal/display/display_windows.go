//go:build windows

package display

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modUser32 = windows.NewLazySystemDLL("user32.dll")

	procEnumDisplaySettingsW   = modUser32.NewProc("EnumDisplaySettingsW")
	procChangeDisplaySettingsW = modUser32.NewProc("ChangeDisplaySettingsExW")
)

// devModeW mirrors DEVMODEW.
//
// Layout is exact and asserted against 220 bytes in the test. This is the struct a PowerShell
// attempt got wrong, and the consequence was ChangeDisplaySettingsEx returning
// DISP_CHANGE_BADPARAM and EnumDisplaySettings enumerating nothing — which looks like Windows
// refusing the mode rather than the caller passing garbage.
//
// The two unions in DEVMODEW are represented by their display variants, since this package never
// touches printers. Both variants are the same size, so the layout is unaffected.
type devModeW struct {
	DeviceName    [32]uint16
	SpecVersion   uint16
	DriverVersion uint16
	Size          uint16
	DriverExtra   uint16
	Fields        uint32

	// Union with the printer fields: POINTL dmPosition, then dmDisplayOrientation and
	// dmDisplayFixedOutput.
	PositionX          int32
	PositionY          int32
	DisplayOrientation uint32
	DisplayFixedOutput uint32

	Color            int16
	Duplex           int16
	YResolution      int16
	TTOption         int16
	Collate          int16
	FormName         [32]uint16
	LogPixels        uint16
	BitsPerPel       uint32
	PelsWidth        uint32
	PelsHeight       uint32
	DisplayFlags     uint32
	DisplayFrequency uint32
	ICMMethod        uint32
	ICMIntent        uint32
	MediaType        uint32
	DitherType       uint32
	Reserved1        uint32
	Reserved2        uint32
	PanningWidth     uint32
	PanningHeight    uint32
}

// Compile-time assertion that devModeW is exactly the 220 bytes Windows expects on amd64.
//
// This is the check that would have caught the earlier DISP_CHANGE_BADPARAM immediately. A struct
// of the wrong size does not fail loudly — Windows reads dmSize, disagrees, and rejects the call
// with an error that points at the mode rather than at the caller.
var _ [220]byte = [unsafe.Sizeof(devModeW{})]byte{}

// dmFields bits.
const (
	dmBitsPerPel       = 0x00040000
	dmPelsWidth        = 0x00080000
	dmPelsHeight       = 0x00100000
	dmDisplayFrequency = 0x00400000
)

// EnumDisplaySettings indices.
const (
	enumCurrentSettings  = ^uint32(0)     // -1
	enumRegistrySettings = ^uint32(0) - 1 // -2
)

// ChangeDisplaySettingsEx flags.
const (
	cdsUpdateRegistry = 0x00000001
	cdsTest           = 0x00000002
	cdsFullscreen     = 0x00000004
)

// DISP_CHANGE_* return values.
const (
	dispChangeSuccessful  = 0
	dispChangeRestart     = 1
	dispChangeFailed      = -1
	dispChangeBadMode     = -2
	dispChangeNotUpdated  = -3
	dispChangeBadFlags    = -4
	dispChangeBadParam    = -5
	dispChangeBadDualView = -6
)

func newDevMode() devModeW {
	var dm devModeW
	dm.Size = uint16(unsafe.Sizeof(dm))
	return dm
}

// Current returns the display's current mode.
func Current() (Mode, error) {
	dm := newDevMode()
	ret, _, err := procEnumDisplaySettingsW.Call(
		0, // NULL: the default display device
		uintptr(enumCurrentSettings),
		uintptr(unsafe.Pointer(&dm)),
	)
	if ret == 0 {
		return Mode{}, fmt.Errorf("%w: EnumDisplaySettings(ENUM_CURRENT_SETTINGS): %v", ErrNoDisplay, err)
	}
	return modeFromDevMode(&dm), nil
}

// Modes enumerates every mode the display driver offers.
//
// Deduplicated, because a driver typically reports hundreds — every size crossed with every depth
// and refresh rate — and the useful answer is the set of distinct sizes.
func Modes() ([]Mode, error) {
	var all []Mode
	for i := uint32(0); ; i++ {
		dm := newDevMode()
		ret, _, _ := procEnumDisplaySettingsW.Call(
			0,
			uintptr(i),
			uintptr(unsafe.Pointer(&dm)),
		)
		if ret == 0 {
			break // enumeration finished
		}
		all = append(all, modeFromDevMode(&dm))
	}
	if len(all) == 0 {
		// A basic display adapter driving no physical monitor can legitimately offer no
		// enumerable modes at all. That is an answer, not a failure, so it is reported as an
		// empty list with no error and the caller decides.
		return nil, nil
	}
	return DedupeModes(all), nil
}

// RawModeCount reports how many modes the driver enumerated before deduplication, which is useful
// for telling "the driver offers one mode" apart from "the enumeration call is failing".
func RawModeCount() int {
	n := 0
	for i := uint32(0); ; i++ {
		dm := newDevMode()
		ret, _, _ := procEnumDisplaySettingsW.Call(0, uintptr(i), uintptr(unsafe.Pointer(&dm)))
		if ret == 0 {
			return n
		}
		n++
	}
}

func modeFromDevMode(dm *devModeW) Mode {
	return Mode{
		Width:        int(dm.PelsWidth),
		Height:       int(dm.PelsHeight),
		BitsPerPixel: int(dm.BitsPerPel),
		Frequency:    int(dm.DisplayFrequency),
	}
}

// TestMode reports whether the driver would accept a mode, without applying it.
func TestMode(m Mode) error {
	return changeMode(m, cdsTest)
}

// SetMode applies a mode and persists it to the registry.
//
// Persisting matters on a headless host: the change must survive the session, and a mode applied
// only in memory is lost the moment anything re-enumerates the display.
func SetMode(m Mode) error {
	return changeMode(m, cdsUpdateRegistry)
}

func changeMode(m Mode, flags uint32) error {
	if m.Width <= 0 || m.Height <= 0 {
		return fmt.Errorf("mode dimensions must be positive, got %dx%d", m.Width, m.Height)
	}

	dm := newDevMode()
	dm.PelsWidth = uint32(m.Width)
	dm.PelsHeight = uint32(m.Height)
	dm.Fields = dmPelsWidth | dmPelsHeight

	// Only advertise the fields actually being set. Setting a dmFields bit without a meaningful
	// value is how a mode change gets rejected for a reason unrelated to the resolution asked
	// for.
	if m.BitsPerPixel > 0 {
		dm.BitsPerPel = uint32(m.BitsPerPixel)
		dm.Fields |= dmBitsPerPel
	}
	if m.Frequency > 0 {
		dm.DisplayFrequency = uint32(m.Frequency)
		dm.Fields |= dmDisplayFrequency
	}

	ret, _, _ := procChangeDisplaySettingsW.Call(
		0, // NULL device name: the default display
		uintptr(unsafe.Pointer(&dm)),
		0, // no window handle
		uintptr(flags),
		0, // no additional parameter
	)

	switch int32(ret) {
	case dispChangeSuccessful:
		return nil
	case dispChangeRestart:
		return ErrRestartRequired
	case dispChangeBadMode:
		return fmt.Errorf("%w: %s", ErrModeUnsupported, m)
	case dispChangeFailed:
		return fmt.Errorf("the display driver failed the mode change to %s", m)
	case dispChangeNotUpdated:
		return fmt.Errorf("mode %s applied but could not be written to the registry", m)
	case dispChangeBadFlags:
		return fmt.Errorf("bad flags %#x for the mode change", flags)
	case dispChangeBadParam:
		// This is the one that means the caller is wrong, not the driver. Say so, because the
		// obvious reading is that Windows refused the resolution.
		return fmt.Errorf("DISP_CHANGE_BADPARAM changing to %s: the DEVMODE or flags are malformed, "+
			"not the resolution", m)
	case dispChangeBadDualView:
		return fmt.Errorf("mode %s rejected: unsupported in a multi-monitor configuration", m)
	default:
		return fmt.Errorf("ChangeDisplaySettingsEx returned %d for %s", int32(ret), m)
	}
}
