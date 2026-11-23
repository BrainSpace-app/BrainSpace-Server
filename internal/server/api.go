package server

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"

	"github.com/BrainSpace-app/BrainSpace-Server/internal/store"
)

// The API the apps sync through. Everything a document holds is encrypted by the apps: updates, snapshots, images
// and keys are bytes the server stores and hands out to the document's members.

var (
	docPattern   = regexp.MustCompile(`^(user|d-[0-9a-f-]{8,64})$`)
	mediaPattern = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
	keyPattern   = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
)

// maxKeysBytes limits a user's key material and a wrapped document key.
const maxKeysBytes = 64 << 10

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	type provider struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	providers := []provider{}
	for _, p := range s.cfg.Auth.OIDC.Providers {
		providers = append(providers, provider{ID: p.ID, Name: p.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     "brainspace-sync",
		"api":      APIVersion,
		"features": Features,
		"auth": map[string]any{
			"local":         s.cfg.Auth.Local.Enabled,
			"registration":  s.cfg.Auth.Local.Registration,
			"passwordReset": s.cfg.Auth.Local.Enabled && s.mail != nil,
			"oidc":          providers,
		},
		"maxUploadBytes": s.cfg.MaxUploadBytes,
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, user *store.User) {
	used, err := s.store.Usage(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": user.Name, "email": user.Email, "usedBytes": used, "quotaBytes": s.cfg.QuotaBytes})
}

// --- the user's keys ---

func (s *Server) getKeys(w http.ResponseWriter, _ *http.Request, user *store.User) {
	if user.Keys == "" {
		fail(w, http.StatusNotFound, "no keys yet")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(user.Keys))
}

func (s *Server) putKeys(w http.ResponseWriter, r *http.Request, user *store.User) {
	data, ok := readBody(w, r, maxKeysBytes)
	if !ok {
		return
	}
	// the server reads only the public key, which others need to share with this user
	var keys struct {
		PublicKey string `json:"publicKey"`
	}
	if err := json.Unmarshal(data, &keys); err != nil || keys.PublicKey == "" {
		fail(w, http.StatusBadRequest, "the keys must be JSON with a publicKey")
		return
	}
	// the first keys can be set freely; replacing them needs If-Match, so two devices setting up at once do not
	// overwrite each other's vault
	if user.Keys != "" && r.Header.Get("If-Match") != `"`+hashToken(user.Keys)+`"` {
		fail(w, http.StatusPreconditionFailed, "the keys were changed meanwhile")
		return
	}
	if err := s.store.SetKeys(r.Context(), user.ID, string(data), keys.PublicKey); err != nil {
		s.failStore(w, err)
		return
	}
	w.Header().Set("ETag", `"`+hashToken(string(data))+`"`)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) userKey(w http.ResponseWriter, r *http.Request, _ *store.User) {
	other, err := s.store.UserByName(r.Context(), r.PathValue("name"))
	if err != nil || other.Disabled {
		fail(w, http.StatusNotFound, "there is no such user")
		return
	}
	// an account that never connected an app: it has no key to share with yet
	if other.PublicKey == "" {
		fail(w, http.StatusConflict, "this user has not set up sync yet")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": other.Name, "publicKey": other.PublicKey})
}

// --- documents ---

// doc finds the caller's document named in the path; it answers itself when there is none.
func (s *Server) doc(w http.ResponseWriter, r *http.Request, user *store.User, create bool) *store.Doc {
	id := r.PathValue("doc")
	if !docPattern.MatchString(id) {
		fail(w, http.StatusBadRequest, "not a document id")
		return nil
	}
	var doc *store.Doc
	var err error
	if create {
		doc, err = s.store.EnsureDoc(r.Context(), user.ID, id)
	} else {
		doc, err = s.store.Doc(r.Context(), user.ID, id)
	}
	if err != nil {
		s.failStore(w, err)
		return nil
	}
	return doc
}

// writable is doc for a request that changes the document.
func (s *Server) writable(w http.ResponseWriter, r *http.Request, user *store.User, create bool) *store.Doc {
	doc := s.doc(w, r, user, create)
	if doc != nil && !doc.CanWrite() {
		fail(w, http.StatusForbidden, "this document is shared with you for reading only")
		return nil
	}
	return doc
}

// room tells whether the document's owner may store size more bytes; it answers itself when not. It refuses early,
// before a body is read; the store checks again as it stores.
func (s *Server) room(w http.ResponseWriter, r *http.Request, doc *store.Doc, size int64) bool {
	full, err := s.full(r.Context(), doc, size)
	if err != nil {
		s.failStore(w, err)
		return false
	}
	if full {
		storageFull(w)
		return false
	}
	return true
}

func (s *Server) full(ctx context.Context, doc *store.Doc, size int64) (bool, error) {
	if s.cfg.QuotaBytes == 0 {
		return false, nil
	}
	used, err := s.store.Usage(ctx, doc.OwnerID)
	return used+size > s.cfg.QuotaBytes, err
}

func storageFull(w http.ResponseWriter) {
	fail(w, http.StatusInsufficientStorage, "the storage of this document's owner is full")
}

func (s *Server) changed(r *http.Request, doc *store.Doc) {
	if ids, err := s.store.MemberIDs(r.Context(), doc); err == nil {
		s.hub.tell(ids, doc.ID)
	}
}

func (s *Server) listDocs(w http.ResponseWriter, r *http.Request, user *store.User) {
	docs, err := s.store.Docs(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	type entry struct {
		ID    string `json:"id"`
		Role  string `json:"role"`
		Owner string `json:"owner"`
		Seq   int64  `json:"seq"`
	}
	out := []entry{}
	for _, d := range docs {
		out = append(out, entry{ID: d.ID, Role: d.Role, Owner: d.Owner, Seq: d.LastSeq})
	}
	writeJSON(w, http.StatusOK, out)
}

// getUpdates answers with the updates after ?after=, each as its number (8 bytes), its length (4 bytes) and its
// bytes. X-More tells that there are more to fetch, X-Update-Count how many the document holds.
func (s *Server) getUpdates(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	updates, count, more, err := s.store.Updates(r.Context(), doc, after, 32<<20)
	if err != nil {
		s.failStore(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Update-Count", strconv.Itoa(count))
	w.Header().Set("X-Role", doc.Role)
	if more {
		w.Header().Set("X-More", "1")
	}
	var head [12]byte
	for _, u := range updates {
		binary.BigEndian.PutUint64(head[:8], uint64(u.Seq))
		binary.BigEndian.PutUint32(head[8:], uint32(len(u.Data)))
		_, _ = w.Write(head[:])
		_, _ = w.Write(u.Data)
	}
}

func (s *Server) postUpdate(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.writable(w, r, user, true)
	if doc == nil {
		return
	}
	if r.ContentLength > s.cfg.MaxUploadBytes {
		fail(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	allowance := s.allowance(doc, user)
	defer allowance.release()
	if !allowance.takeWrite(w) || !allowance.takeUpTo(w, r.ContentLength) {
		return
	}
	data, ok := readBody(w, r, s.cfg.MaxUploadBytes)
	if !ok {
		return
	}
	if len(data) == 0 {
		fail(w, http.StatusBadRequest, "empty")
		return
	}
	if !s.room(w, r, doc, int64(len(data))) || !allowance.takeUpTo(w, int64(len(data))) {
		return
	}
	seq, err := s.store.AddUpdate(r.Context(), doc, data, s.cfg.QuotaBytes)
	if err != nil {
		s.failStore(w, err)
		return
	}
	allowance.keep()
	s.changed(r, doc)
	writeJSON(w, http.StatusOK, map[string]int64{"seq": seq})
}

// putSnapshot replaces the updates up to a number. Only the owner may: it deletes what everyone wrote.
func (s *Server) putSnapshot(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	if doc.Role != "owner" {
		fail(w, http.StatusForbidden, "only the owner of a document replaces its updates by a snapshot")
		return
	}
	upto, err := strconv.ParseInt(r.URL.Query().Get("upto"), 10, 64)
	if err != nil || upto < 1 || upto > doc.LastSeq {
		fail(w, http.StatusBadRequest, "upto must be the number of an update the snapshot includes")
		return
	}
	if !coversWhatWasRead(w, r, doc, upto) {
		return
	}
	data, ok := readBody(w, r, s.cfg.MaxUploadBytes)
	if !ok {
		return
	}
	if len(data) == 0 {
		fail(w, http.StatusBadRequest, "empty")
		return
	}
	if err := s.store.Snapshot(r.Context(), doc, upto, data); err != nil {
		s.failStore(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// coversWhatWasRead checks X-Seq, the last update the app had read as it built the snapshot: the snapshot must not
// replace an update after it. It answers itself when it refuses. Apps from before X-Seq send none and are not checked.
func coversWhatWasRead(w http.ResponseWriter, r *http.Request, doc *store.Doc, upto int64) bool {
	header := r.Header.Get("X-Seq")
	if header == "" {
		return true
	}
	read, err := strconv.ParseInt(header, 10, 64)
	if err != nil || read < 1 || read > doc.LastSeq {
		fail(w, http.StatusBadRequest, "X-Seq must be the number of the last update the app had read")
		return false
	}
	if read < upto {
		fail(w, http.StatusConflict, "the snapshot would replace updates the app has not read")
		return false
	}
	return true
}

// deleteUpdate removes one update, e.g. a broken one or one a member should not have sent. Only the owner may.
func (s *Server) deleteUpdate(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	if doc.Role != "owner" {
		fail(w, http.StatusForbidden, "only the owner of a document deletes its updates")
		return
	}
	seq, err := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	if err != nil || seq < 1 {
		fail(w, http.StatusBadRequest, "not the number of an update")
		return
	}
	if err := s.store.DeleteUpdate(r.Context(), doc, seq); errors.Is(err, store.ErrSnapshot) {
		fail(w, http.StatusConflict, "this is a snapshot of every update up to its number, it is not deleted as one update")
		return
	} else if err != nil {
		s.failStore(w, err)
		return
	}
	s.changed(r, doc)
	w.WriteHeader(http.StatusNoContent)
}

// --- images ---

func (s *Server) mediaPath(doc *store.Doc, id string) string {
	return filepath.Join(s.cfg.DataDir, "media", strconv.FormatInt(doc.PK, 10), id)
}

// queryMedia tells which of the ids in the body the document has.
func (s *Server) queryMedia(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	data, ok := readBody(w, r, 4<<20)
	if !ok {
		return
	}
	var ids []string
	if err := json.Unmarshal(data, &ids); err != nil {
		fail(w, http.StatusBadRequest, "the body must be a list of ids")
		return
	}
	have, err := s.store.MediaIDs(r.Context(), doc)
	if err != nil {
		s.failStore(w, err)
		return
	}
	out := []string{}
	for _, id := range ids {
		if have[id] {
			out = append(out, id)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) getMedia(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	id := r.PathValue("id")
	if doc == nil {
		return
	}
	if !mediaPattern.MatchString(id) {
		fail(w, http.StatusBadRequest, "not an image id")
		return
	}
	file, err := os.Open(s.mediaPath(doc, id))
	if errors.Is(err, os.ErrNotExist) {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	defer file.Close()
	if info, err := file.Stat(); err == nil {
		w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = io.Copy(w, file)
}

func (s *Server) putMedia(w http.ResponseWriter, r *http.Request, user *store.User) {
	id := r.PathValue("id")
	if !mediaPattern.MatchString(id) {
		fail(w, http.StatusBadRequest, "not an image id")
		return
	}
	doc := s.writable(w, r, user, true)
	if doc == nil {
		return
	}
	if have, err := s.hasMedia(r.Context(), doc, id); err != nil || have {
		s.storedAlready(w, err)
		return
	}
	if r.ContentLength > s.cfg.MaxUploadBytes {
		fail(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	if r.ContentLength > 0 {
		if full, err := s.full(r.Context(), doc, r.ContentLength); err != nil {
			s.failStore(w, err)
			return
		} else if full {
			// a parallel upload of the same image may have filled the storage with it
			if have, err := s.hasMedia(r.Context(), doc, id); err != nil || have {
				s.storedAlready(w, err)
			} else {
				storageFull(w)
			}
			return
		}
	}
	allowance := s.allowance(doc, user)
	defer allowance.release()
	if !allowance.takeWrite(w) || !allowance.takeUpTo(w, r.ContentLength) {
		return
	}
	path := s.mediaPath(doc, id)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		s.failStore(w, err)
		return
	}
	// under another name first, so a reader never finds half an image
	temporary, size, ok := s.receive(w, r, path)
	if !ok {
		return
	}
	defer os.Remove(temporary)
	if size == 0 {
		fail(w, http.StatusBadRequest, "empty")
		return
	}
	if !allowance.takeUpTo(w, size) {
		return
	}
	if err := os.Rename(temporary, path); err != nil {
		s.failStore(w, err)
		return
	}
	added, err := s.store.AddMedia(r.Context(), doc, id, size, s.cfg.QuotaBytes)
	if err != nil {
		if errors.Is(err, store.ErrQuota) {
			_ = os.Remove(path)
		}
		s.failStore(w, err)
		return
	}
	if added {
		allowance.keep()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) hasMedia(ctx context.Context, doc *store.Doc, id string) (bool, error) {
	have, err := s.store.MediaIDs(ctx, doc)
	return have[id], err
}

// storedAlready answers an upload of an image that is there: images are named by their content.
func (s *Server) storedAlready(w http.ResponseWriter, err error) {
	if err != nil {
		s.failStore(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// receive writes the request's body, of at most MaxUploadBytes, to a new file next to path; it answers itself when
// that fails.
func (s *Server) receive(w http.ResponseWriter, r *http.Request, path string) (string, int64, bool) {
	file, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp-*")
	if err != nil {
		s.failStore(w, err)
		return "", 0, false
	}
	size, err := io.Copy(file, http.MaxBytesReader(w, r.Body, s.cfg.MaxUploadBytes))
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(file.Name())
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			fail(w, http.StatusRequestEntityTooLarge, "too large")
		} else {
			fail(w, http.StatusBadRequest, "the request could not be read")
		}
		return "", 0, false
	}
	return file.Name(), size, true
}

// --- a document's keys and members ---

type wireKey struct {
	ID      string `json:"id"`
	Wrapped string `json:"wrapped"` // base64
}

func (s *Server) getDocKeys(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	keys, err := s.store.DocKeys(r.Context(), doc, user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	out := []wireKey{}
	for _, k := range keys {
		out = append(out, wireKey{ID: k.ID, Wrapped: base64.StdEncoding.EncodeToString(k.Wrapped)})
	}
	writeJSON(w, http.StatusOK, out)
}

// putDocKey stores a key of the document, wrapped for members: the body maps user names to the wrapped key. Anyone
// who can write may add their own copy; only the owner gives copies to others.
func (s *Server) putDocKey(w http.ResponseWriter, r *http.Request, user *store.User) {
	keyID := r.PathValue("key")
	if !keyPattern.MatchString(keyID) {
		fail(w, http.StatusBadRequest, "not a key id")
		return
	}
	data, ok := readBody(w, r, 4<<20)
	if !ok {
		return
	}
	var body map[string]string
	if err := json.Unmarshal(data, &body); err != nil || len(body) == 0 {
		fail(w, http.StatusBadRequest, "the body must map user names to wrapped keys")
		return
	}
	doc := s.writable(w, r, user, true)
	if doc == nil {
		return
	}
	wrapped := map[int64][]byte{}
	for name, value := range body {
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil || len(raw) == 0 || len(raw) > maxKeysBytes {
			fail(w, http.StatusBadRequest, "a wrapped key is not valid")
			return
		}
		id := user.ID
		if store.CleanName(name) != user.Name {
			if doc.Role != "owner" {
				fail(w, http.StatusForbidden, "only the owner gives keys to others")
				return
			}
			other, err := s.store.UserByName(r.Context(), name)
			if err != nil {
				s.failStore(w, err)
				return
			}
			id = other.ID
		}
		wrapped[id] = raw
	}
	if err := s.store.PutDocKeys(r.Context(), doc, keyID, wrapped); err != nil {
		s.failStore(w, err)
		return
	}
	s.changed(r, doc)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) getMembers(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	members, err := s.store.Members(r.Context(), doc)
	if err != nil {
		s.failStore(w, err)
		return
	}
	type entry struct {
		Name string `json:"name"`
		Role string `json:"role"`
	}
	out := []entry{}
	for _, m := range members {
		out = append(out, entry{Name: m.Name, Role: m.Role})
	}
	writeJSON(w, http.StatusOK, out)
}

// putMember shares the document with a user, or changes their role. The body carries the role and the document's
// keys wrapped for that user.
func (s *Server) putMember(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	if doc.Role != "owner" || doc.ID == "user" {
		fail(w, http.StatusForbidden, "only the owner of a deck can share it")
		return
	}
	data, ok := readBody(w, r, 4<<20)
	if !ok {
		return
	}
	var body struct {
		Role string    `json:"role"`
		Keys []wireKey `json:"keys"`
	}
	if err := json.Unmarshal(data, &body); err != nil || (body.Role != "read" && body.Role != "write") {
		fail(w, http.StatusBadRequest, "the role must be read or write")
		return
	}
	other, err := s.store.UserByName(r.Context(), r.PathValue("name"))
	if err != nil || other.Disabled || other.ID == user.ID {
		fail(w, http.StatusNotFound, "there is no such user")
		return
	}
	keys := []store.DocKey{}
	for _, k := range body.Keys {
		raw, err := base64.StdEncoding.DecodeString(k.Wrapped)
		if err != nil || !keyPattern.MatchString(k.ID) || len(raw) == 0 || len(raw) > maxKeysBytes {
			fail(w, http.StatusBadRequest, "a key is not valid")
			return
		}
		keys = append(keys, store.DocKey{ID: k.ID, Wrapped: raw})
	}
	if err := s.store.Share(r.Context(), doc, other.ID, body.Role, keys); err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, http.StatusConflict, "this user has a deck of their own with the same origin")
			return
		}
		s.failStore(w, err)
		return
	}
	s.hub.tell([]int64{other.ID}, doc.ID)
	w.WriteHeader(http.StatusNoContent)
}

// deleteMember ends sharing with a user; a member can also leave by naming themselves.
func (s *Server) deleteMember(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	other, err := s.store.UserByName(r.Context(), r.PathValue("name"))
	if err != nil {
		s.failStore(w, err)
		return
	}
	if doc.Role != "owner" && other.ID != user.ID {
		fail(w, http.StatusForbidden, "only the owner can end sharing with others")
		return
	}
	if err := s.store.Unshare(r.Context(), doc, other.ID); err != nil {
		s.failStore(w, err)
		return
	}
	s.hub.tell([]int64{other.ID}, doc.ID)
	w.WriteHeader(http.StatusNoContent)
}
