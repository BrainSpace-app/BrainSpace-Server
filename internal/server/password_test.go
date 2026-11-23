package server

import (
	"encoding/base64"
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
	for _, params := range []string{"m=32768,t=3,p=0", "m=4294967295,t=3,p=1", "m=32768,t=100000,p=1", "m=4,t=3,p=1",
		"m=32768,t=0,p=1", "m=1048576,t=16,p=16", "m=131072,t=12,p=1", "m=32768,t=3,p=1junk", "m=032768,t=3,p=1"} {
		changed := append([]string{}, parts...)
		changed[3] = params
		if CheckPassword(strings.Join(changed, "$"), "correct horse battery") {
			t.Errorf("a hash with %s was checked", params)
		}
	}
	for _, c := range []struct {
		index int
		value string
	}{
		{0, "junk"}, {2, "v=19junk"},
		{4, base64.RawStdEncoding.EncodeToString([]byte("short"))},
		{5, base64.RawStdEncoding.EncodeToString(make([]byte, 8))},
		{5, base64.RawStdEncoding.EncodeToString(make([]byte, 65))},
	} {
		changed := append([]string{}, parts...)
		changed[c.index] = c.value
		if CheckPassword(strings.Join(changed, "$"), "correct horse battery") {
			t.Errorf("a hash with %q in part %d was checked", c.value, c.index)
		}
	}
}
