package server

import (
	"strings"
	"testing"
)

func FuzzCheckPassword(f *testing.F) {
	f.Add(HashPassword("correct horse battery"), "correct horse battery")
	f.Add("$argon2id$v=19$m=32768,t=3,p=0$c2FsdHNhbHQ$a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5", "x")
	f.Add("$argon2id$v=19$m=4294967295,t=4294967295,p=255$c2FsdHNhbHQ$a2V5", "x")
	f.Add("$argon2id$v=19$m=8,t=1,p=1$$", "")
	f.Add("$argon2i$v=19$m=32768,t=3,p=1$c2FsdHNhbHQ$a2V5a2V5", "x")
	f.Fuzz(func(t *testing.T, hash, password string) {
		// must not panic, nor take long: a parsed hash outside the bounds is refused before hashing
		if CheckPassword(hash, password) && !strings.HasPrefix(hash, "$argon2id$") {
			t.Fatalf("%q matched %q", hash, password)
		}
	})
}

func TestCheckPasswordRefusesHashesItWouldNotMake(t *testing.T) {
	good := HashPassword("correct horse battery")
	if !CheckPassword(good, "correct horse battery") || CheckPassword(good, "wrong") {
		t.Fatal("a hash this server made")
	}
	parts := strings.Split(good, "$")
	for _, params := range []string{"m=32768,t=3,p=0", "m=4294967295,t=3,p=1", "m=32768,t=100000,p=1", "m=4,t=3,p=1"} {
		changed := append([]string{}, parts...)
		changed[3] = params
		if CheckPassword(strings.Join(changed, "$"), "correct horse battery") {
			t.Errorf("a hash with %s was checked", params)
		}
	}
}
