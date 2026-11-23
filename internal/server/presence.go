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
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	if ok, wait := s.presence.allow(strconv.FormatInt(user.ID, 10) + " " + strconv.FormatInt(doc.PK, 10)); !ok {
		setRetryAfter(w, wait)
		fail(w, http.StatusTooManyRequests, "too many requests")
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
