package server

import "testing"

func TestHubForgetsAUserWithoutStreams(t *testing.T) {
	h := newHub()
	_, stopFirst := h.listen(1)
	_, stopSecond := h.listen(1)
	stopFirst()
	if len(h.listeners) != 1 {
		t.Fatalf("one stream is still open, listeners: %v", h.listeners)
	}
	stopSecond()
	if len(h.listeners) != 0 {
		t.Fatalf("listeners after the last stream ended: %v", h.listeners)
	}
}
