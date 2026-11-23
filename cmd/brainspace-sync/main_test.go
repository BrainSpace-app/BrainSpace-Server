package main

import (
	"io"
	"strings"
	"testing"
)

func TestDeletingAnAccountNeedsItsNameTypedAgain(t *testing.T) {
	for _, c := range []struct {
		typed string
		ok    bool
	}{
		{"ada\n", true},
		{"ada", true},
		{"  ada \r\n", true},
		{"adb\n", false},
		{"\n", false},
		{"", false},
	} {
		err := confirmDeletion(strings.NewReader(c.typed), io.Discard, "ada")
		if (err == nil) != c.ok {
			t.Errorf("typed %q: err = %v", c.typed, err)
		}
	}
}
