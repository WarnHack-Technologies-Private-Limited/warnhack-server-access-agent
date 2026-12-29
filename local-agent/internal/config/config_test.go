package config

import "testing"

func TestAutoUpdate(t *testing.T) {
	t.Setenv("CONFIG_DIR", t.TempDir())
	for value, want := range map[string]bool{
		"": true, "true": true, "TRUE": true, "1": true, "on": true, "yes": true,
		"false": false, "False": false, "0": false, "off": false, "no": false, "flase": false,
	} {
		t.Setenv("AUTO_UPDATE", value)
		if got := Load().AutoUpdate; got != want {
			t.Errorf("AUTO_UPDATE=%q: %v", value, got)
		}
	}
}
