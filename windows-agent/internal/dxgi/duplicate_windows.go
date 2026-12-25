//go:build windows

package dxgi

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Probe enumerates every adapter and output and attempts Desktop Duplication on each.
//
// It reports what happened rather than stopping at the first failure, because the useful
// output is the whole matrix: which adapter, which output, which HRESULT. A single error
// says nothing about whether a different output would have worked.
//
// acquireTimeoutMs bounds each AcquireNextFrame call. A timeout is not a failure — it means
// the desktop has not changed, which is the normal idle case.
func Probe(acquireTimeoutMs uint32) ([]AdapterInfo, error) {
	var factory unsafe.Pointer
	ret, _, _ := procCreateDXGIFactory1.Call(
		uintptr(unsafe.Pointer(&iidIDXGIFactory1)),
		uintptr(unsafe.Pointer(&factory)),
	)
	if hr := HResult(uint32(ret)); !hr.OK() {
		return nil, fmt.Errorf("CreateDXGIFactory1: %s", hr)
	}
	defer release(factory)

	var adapters []AdapterInfo
	for i := 0; ; i++ {
		var adapter unsafe.Pointer
		if hr := comCall(factory, slotFactoryEnumAdapters1, uintptr(i), uintptr(unsafe.Pointer(&adapter))); !hr.OK() {
			break // DXGI_ERROR_NOT_FOUND ends the enumeration
		}

		info := AdapterInfo{Index: i}

		var desc dxgiAdapterDesc1
		if hr := comCall(adapter, slotAdapter1GetDesc1, uintptr(unsafe.Pointer(&desc))); hr.OK() {
			info.Description = windows.UTF16ToString(desc.Description[:])
			info.VendorID = desc.VendorID
			info.VideoMemMB = uint64(desc.DedicatedVideoMemory) / (1 << 20)
			// DXGI_ADAPTER_FLAG_SOFTWARE = 2. A software adapter also implies no
			// hardware encoder, which is what matters here.
			info.Software = desc.Flags&2 != 0
		}

		info.Outputs = probeAdapterOutputs(adapter, acquireTimeoutMs, &info)
		adapters = append(adapters, info)
		release(adapter)
	}

	if len(adapters) == 0 {
		return nil, fmt.Errorf("no DXGI adapters enumerated")
	}
	return adapters, nil
}

// probeAdapterOutputs walks one adapter's outputs and tries to duplicate each.
func probeAdapterOutputs(adapter unsafe.Pointer, timeoutMs uint32, info *AdapterInfo) []OutputInfo {
	// A D3D11 device is required to duplicate an output, and it must live on the same
	// adapter as that output.
	device, err := createDevice(adapter)
	if err != nil {
		info.Err = err.Error()
		return nil
	}
	defer release(device)

	var outputs []OutputInfo
	for j := 0; ; j++ {
		var output unsafe.Pointer
		if hr := comCall(adapter, slotAdapterEnumOutputs, uintptr(j), uintptr(unsafe.Pointer(&output))); !hr.OK() {
			break
		}

		oi := OutputInfo{Index: j}

		var od dxgiOutputDesc
		if hr := comCall(output, slotOutputGetDesc, uintptr(unsafe.Pointer(&od))); hr.OK() {
			oi.DeviceName = windows.UTF16ToString(od.DeviceName[:])
			oi.AttachedToDesktop = od.AttachedToDesktop != 0
			oi.Width = od.DesktopCoordinates.Right - od.DesktopCoordinates.Left
			oi.Height = od.DesktopCoordinates.Bottom - od.DesktopCoordinates.Top
		}

		output1, hr := queryInterface(output, &iidIDXGIOutput1)
		if !hr.OK() {
			// No IDXGIOutput1 means no duplication support at all on this output.
			oi.DuplicateResult = hr
			outputs = append(outputs, oi)
			release(output)
			continue
		}

		tryDuplicate(output1, device, timeoutMs, &oi)

		release(output1)
		release(output)
		outputs = append(outputs, oi)
	}
	return outputs
}

// tryDuplicate attempts duplication on one output and one frame acquisition, recording the
// outcome into oi.
func tryDuplicate(output1, device unsafe.Pointer, timeoutMs uint32, oi *OutputInfo) {
	var dupl unsafe.Pointer
	oi.DuplicateResult = comCall(output1, slotOutput1DuplicateOutput, uintptr(device), uintptr(unsafe.Pointer(&dupl)))
	if !oi.DuplicateResult.OK() {
		return
	}
	defer release(dupl)

	var dd dxgiOutduplDesc
	if hr := comCall(dupl, slotDuplGetDesc, uintptr(unsafe.Pointer(&dd))); hr.OK() {
		oi.FrameWidth = dd.ModeDesc.Width
		oi.FrameHeight = dd.ModeDesc.Height
		oi.InSystemMemory = dd.DesktopImageInSystemMemory != 0
	}

	// The first AcquireNextFrame after DuplicateOutput commonly times out because nothing
	// has changed yet. Retry a few times so an idle desktop is not misreported as broken.
	for attempt := 0; attempt < 3; attempt++ {
		var frameInfo dxgiOutduplFrameInfo
		var resource unsafe.Pointer

		oi.AcquireResult = comCall(dupl, slotDuplAcquireNextFrame,
			uintptr(timeoutMs),
			uintptr(unsafe.Pointer(&frameInfo)),
			uintptr(unsafe.Pointer(&resource)),
		)
		if oi.AcquireResult.OK() {
			release(resource)
			comCall(dupl, slotDuplReleaseFrame)
			oi.FrameAcquired = true
			oi.AccumulatedFrames = frameInfo.AccumulatedFrames
			oi.LastPresentTime = frameInfo.LastPresentTime
			return
		}
		if !oi.AcquireResult.IsTimeout() {
			return // a real error; report it rather than retrying
		}
	}
}

// createDevice makes a D3D11 device on a specific adapter.
//
// DriverType must be UNKNOWN when an adapter is supplied. Passing HARDWARE together with an
// adapter returns E_INVALIDARG, which is a confusing failure to chase down.
func createDevice(adapter unsafe.Pointer) (unsafe.Pointer, error) {
	levels := []uint32{d3dFeatureLevel11_0, d3dFeatureLevel10_1, d3dFeatureLevel10_0, d3dFeatureLevel9_1}

	var device unsafe.Pointer
	var chosenLevel uint32

	ret, _, _ := procD3D11CreateDevice.Call(
		uintptr(adapter),
		uintptr(d3dDriverTypeUnknown),
		0, // Software module
		0, // Flags
		uintptr(unsafe.Pointer(&levels[0])),
		uintptr(len(levels)),
		uintptr(d3d11SDKVersion),
		uintptr(unsafe.Pointer(&device)),
		uintptr(unsafe.Pointer(&chosenLevel)),
		0, // immediate context not needed for duplication
	)
	if hr := HResult(uint32(ret)); !hr.OK() {
		return nil, fmt.Errorf("D3D11CreateDevice: %s", hr)
	}
	return device, nil
}
