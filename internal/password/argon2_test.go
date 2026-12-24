package password

import (
	"strings"
	"testing"
)

var fast = Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1}

func TestHashVerify(t *testing.T) {
	h, err := Hash("rahasia-panjang", fast)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("format tidak sesuai: %s", h[:30])
	}
	if ok, err := Verify("rahasia-panjang", h); err != nil || !ok {
		t.Fatalf("password benar harus lolos: ok=%v err=%v", ok, err)
	}
	if ok, _ := Verify("salah", h); ok {
		t.Fatal("password salah harus ditolak")
	}
}

func TestSaltUnik(t *testing.T) {
	a, _ := Hash("sama", fast)
	b, _ := Hash("sama", fast)
	if a == b {
		t.Fatal("salt harus acak")
	}
}

func TestVerifyHashRusak(t *testing.T) {
	for _, bad := range []string{"", "plain", "$bcrypt$x$y$z$w", "$argon2id$v=19$m=x$a$b"} {
		if _, err := Verify("x", bad); err == nil {
			t.Errorf("hash %q seharusnya error", bad)
		}
	}
}
