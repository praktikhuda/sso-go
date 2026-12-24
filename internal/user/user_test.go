package user

import "testing"

func TestNormalizeEmail(t *testing.T) {
	got, err := NormalizeEmail("  Samsul@Example.COM ")
	if err != nil || got != "samsul@example.com" {
		t.Fatalf("got %q err %v", got, err)
	}
	for _, bad := range []string{"", "tanpa-at", "a@", "Nama <a@b.co>"} {
		if _, err := NormalizeEmail(bad); err == nil {
			t.Errorf("%q seharusnya ditolak", bad)
		}
	}
}
