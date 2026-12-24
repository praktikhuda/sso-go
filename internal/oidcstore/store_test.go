package oidcstore

import "testing"

func TestValidateRedirect(t *testing.T) {
	ok := []string{
		"https://clip.praktik.web.id/auth/callback",
		"https://clip.praktik.web.id/",
		"http://localhost:3000/cb",
		"http://127.0.0.1:8080/cb",
	}
	for _, u := range ok {
		if err := ValidateRedirect(u); err != nil {
			t.Errorf("%q seharusnya valid: %v", u, err)
		}
	}
	bad := []string{
		"", "clip.praktik.web.id/cb", "/relatif", "http://clip.praktik.web.id/cb",
		"https://*.praktik.web.id/cb", "https://a.example/cb#frag", "https://user:pw@a.example/cb",
		"javascript:alert(1)", "https://a.example/cb with space", "ftp://a.example/cb", "https:///tanpa-host",
	}
	for _, u := range bad {
		if err := ValidateRedirect(u); err == nil {
			t.Errorf("%q seharusnya ditolak", u)
		}
	}
}
