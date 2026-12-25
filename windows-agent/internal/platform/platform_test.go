package platform

import (
	"errors"
	"runtime"
	"testing"
)

func TestMinSupportedBuildIsWindows10_1809(t *testing.T) {
	// 17763 is Windows 10 1809 and Windows Server 2019. Every other member of the
	// supported set (Server 2022 = 20348, Windows 11 = 22000+, Server 2025 = 26100)
	// is above it, so this one floor covers the whole set.
	if MinSupportedBuild != 17763 {
		t.Fatalf("MinSupportedBuild = %d, want 17763", MinSupportedBuild)
	}
}

func TestUnsupportedErrorCategoryIsStable(t *testing.T) {
	// An unsupported platform is reported with a category. The
	// string is part of the contract with the control plane; the detail is
	// not.
	err := unsupported("anything")
	var ue *UnsupportedError
	if !errors.As(err, &ue) {
		t.Fatal("unsupported() must return an *UnsupportedError")
	}
	if ue.Category != "unsupported-platform" {
		t.Errorf("Category = %q, want %q", ue.Category, "unsupported-platform")
	}
}

func TestDetectRefusesNonWindows(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("this assertion is about the non-Windows build")
	}
	_, err := Detect()
	if err == nil {
		t.Fatal("Detect() on " + runtime.GOOS + " must fail")
	}
	var ue *UnsupportedError
	if !errors.As(err, &ue) {
		t.Fatalf("error = %v, want *UnsupportedError", err)
	}
}

func TestCheckArchRejectsNonAmd64(t *testing.T) {
	// x64 only; ARM64 Windows hosts are explicitly out of scope.
	err := checkArch()
	if runtime.GOARCH == "amd64" {
		if err != nil {
			t.Fatalf("checkArch() on amd64 = %v, want nil", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("checkArch() on %s = nil, want an error", runtime.GOARCH)
	}
}
