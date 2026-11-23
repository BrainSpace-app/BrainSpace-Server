package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

const (
	maxPresenceBytes = 4 << 10
	// presencePerMinute is what one member may send per document: two a second, with as many at once.
	presencePerMinute = 120
	// presencePerSenderMinute caps a user over all documents, so many decks do not multiply the limit.
	presencePerSenderMinute = 600
)

type presenceMessage struct {
	Doc  string `json:"doc"`
	From string `json:"from"`
	Data []byte `json:"data"`
}

// postPresence passes what a member's app tells about them, encrypted, on to the apps of the document's other
// members as `event: presence`, and stores nothing. It skips the sender's own devices: presence is about who else is
// there.
func (s *Server) postPresence(w http.ResponseWriter, r *http.Request, user *store.User) {
	sender := strconv.FormatInt(user.ID, 10)
	if !withinLimit(w, s.presenceSenders, sender) {
		return
	}
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	data, ok := readBody(w, r, maxPresenceBytes)
	if !ok {
		return
	}
	if len(data) == 0 {
		fail(w, http.StatusBadRequest, "empty")
		return
	}
	if !withinLimit(w, s.presence, sender+" "+strconv.FormatInt(doc.PK, 10)) {
		return
	}
	ids, err := s.store.MemberIDs(r.Context(), doc)
	if err != nil {
		s.failStore(w, err)
		return
	}
	message, _ := json.Marshal(presenceMessage{Doc: doc.ID, From: user.Name, Data: data})
	s.hub.relay(othersThan(user.ID, ids), event{kind: "presence", data: string(message)})
	w.WriteHeader(http.StatusNoContent)
}

func othersThan(userID int64, ids []int64) []int64 {
	out := []int64{}
	for _, id := range ids {
		if id != userID {
			out = append(out, id)
		}
	}
	return out
}

// withinLimit takes a token of the limiter for the key; it answers 429 itself when there is none.
func withinLimit(w http.ResponseWriter, l *limiter, key string) bool {
	ok, wait := l.allow(key)
	if !ok {
		setRetryAfter(w, wait)
		fail(w, http.StatusTooManyRequests, "too many requests")
	}
	return ok
}
