package updater

import "testing"

// Somebody's own build "0.0.0-dev" was replaced by the published program.
func TestDevelopmentBuildsDoNotUpdate(t *testing.T) {
	for version, release := range map[string]bool{
		"4.36.0": true, "v4.36.0": true, "dev": false, "0.0.0-dev": false, "4.37.0-rc1": false, "": false, "4.37": false,
	} {
		if IsRelease(version) != release {
			t.Errorf("%q: release = %v", version, !release)
		}
	}
}
