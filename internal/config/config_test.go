package config

import "testing"

func TestValidateServe(t *testing.T) {
	long := "0123456789abcdef0123456789abcdef"
	ok := Config{DBURL: "x", RedisURL: "x", Issuer: "https://sso.example", KeyEncSecret: long, SessionSecret: long}
	if err := ok.ValidateServe(); err != nil {
		t.Fatalf("seharusnya valid: %v", err)
	}
	cases := map[string]func(c *Config){
		"kosong":        func(c *Config) { c.DBURL = "" },
		"issuer http":   func(c *Config) { c.Issuer = "http://sso.example" },
		"secret pendek": func(c *Config) { c.KeyEncSecret = "pendek" },
	}
	for name, mut := range cases {
		c := ok
		mut(&c)
		if err := c.ValidateServe(); err == nil {
			t.Errorf("%s: seharusnya error", name)
		}
	}
}

func TestRegisterDefaultOff(t *testing.T) {
	t.Setenv("SSO_ALLOW_REGISTER", "")
	if Load().AllowRegister {
		t.Fatal("register harus mati secara default")
	}
}
