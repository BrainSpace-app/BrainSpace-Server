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
		err := confirmDeletion(strings.NewReader(c.typed), io.Discard, "ada", nil)
		if (err == nil) != c.ok {
			t.Errorf("typed %q: err = %v", c.typed, err)
		}
	}
}

func TestDeletingAnAccountNamesItsSharedDecks(t *testing.T) {
	var out strings.Builder
	if err := confirmDeletion(strings.NewReader("ada\n"), &out, "ada", []string{"deck-one", "deck-two"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "deck-one, deck-two") {
		t.Fatalf("the question does not name the shared decks: %q", out.String())
	}
}
