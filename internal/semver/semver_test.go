package semver

import "testing"

func TestParseAndCompare(t *testing.T) {
	valid := []struct {
		in   string
		want Version
	}{
		{"0.1.0", Version{0, 1, 0}},
		{"v0.1.1", Version{0, 1, 1}},
		{"1.20.300", Version{1, 20, 300}},
		{" 2.0.0 ", Version{2, 0, 0}},
	}
	for _, tc := range valid {
		got, err := Parse(tc.in)
		if err != nil {
			t.Fatalf("Parse(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("Parse(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	invalid := []string{"", "dev", "1.0", "1.0.0.0", "01.0.0", "1.0.0-beta.1", "1.0.0+build", "v", "a.b.c", "-1.0.0"}
	for _, in := range invalid {
		if _, err := Parse(in); err == nil {
			t.Fatalf("Parse(%q) expected error, got nil", in)
		}
	}

	if got := (Version{0, 1, 0}).Compare(Version{0, 1, 1}); got != -1 {
		t.Fatalf("expected -1, got %d", got)
	}
	if got := (Version{0, 2, 0}).Compare(Version{0, 1, 9}); got != 1 {
		t.Fatalf("expected 1, got %d", got)
	}
	if got := (Version{1, 0, 0}).Compare(Version{1, 0, 0}); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
}
