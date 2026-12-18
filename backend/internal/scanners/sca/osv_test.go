package sca

import "testing"

func TestVersionGreater(t *testing.T) {
	if !versionGreater("8.3.7", "6.4.5") {
		t.Fatal("8.3.7 should be greater")
	}
	if versionGreater("1.2.3", "1.2.3") {
		t.Fatal("equal should be false")
	}
	if !versionGreater("1.10.0", "1.9.9") {
		t.Fatal("1.10.0 > 1.9.9")
	}
}

func TestPickFixedVersion(t *testing.T) {
	d := &vulnDetails{
		Affected: []struct {
			Ranges []struct {
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			} `json:"ranges"`
		}{
			{Ranges: []struct {
				Events []struct {
					Fixed string `json:"fixed"`
				} `json:"events"`
			}{
				{Events: []struct {
					Fixed string `json:"fixed"`
				}{{Fixed: "6.4.6"}, {Fixed: "8.3.7"}}},
			}},
		},
	}
	if got := pickFixedVersion(d); got != "8.3.7" {
		t.Fatalf("got %s", got)
	}
}
