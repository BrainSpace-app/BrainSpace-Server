package server

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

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

// maxDeckNameBytes limits the name of a deck wrapped for an invited user: a public key, a nonce and a little text.
const maxDeckNameBytes = 1 << 10

func (s *Server) info(w http.ResponseWriter, _ *http.Request) {
	type provider struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		// Available is false while the provider could not be looked up; signing in through it is tried again then.
		Available bool `json:"available"`
	}
	providers := []provider{}
	for _, p := range s.cfg.Auth.OIDC.Providers {
		providers = append(providers, provider{ID: p.ID, Name: p.Name, Available: s.oidc[p.ID].available()})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"name":     "brainspace-sync",
		"api":      APIVersion,
		"features": s.features(),
		"auth": map[string]any{
			"local":            s.cfg.Auth.Local.Enabled,
			"registration":     s.cfg.Auth.Local.Registration.Form(),
			"registrationMode": s.cfg.Auth.Local.Registration.String(),
			"passwordReset":    s.cfg.Auth.Local.Enabled && s.mail != nil,
			"oidc":             providers,
		},
		"maxUploadBytes":      s.cfg.MaxUploadBytes,
		"accountDeletionDays": int(s.cfg.DeletionDelay.Hours() / 24),
	})
}

func (s *Server) me(w http.ResponseWriter, r *http.Request, user *store.User) {
	used, err := s.store.Usage(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": user.Name, "displayName": user.DisplayName, "email": user.Email, "role": user.Role, "usedBytes": used, "quotaBytes": s.quotaOf(user.Quota)})
}

// --- the user's keys ---

func (s *Server) getKeys(w http.ResponseWriter, _ *http.Request, user *store.User) {
	if user.Keys == "" {
		fail(w, http.StatusNotFound, "no keys yet")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", keysETag(user.Keys))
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
	if user.Keys != "" && r.Header.Get("If-Match") != keysETag(user.Keys) {
		fail(w, http.StatusPreconditionFailed, "the keys were changed meanwhile")
		return
	}
	err := s.store.SetKeys(r.Context(), user.ID, user.Keys, string(data), keys.PublicKey)
	if errors.Is(err, store.ErrKeysChanged) {
		fail(w, http.StatusPreconditionFailed, "the keys were changed meanwhile")
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	w.Header().Set("ETag", keysETag(string(data)))
	w.WriteHeader(http.StatusNoContent)
}

func keysETag(keys string) string {
	return `"` + hashToken(keys) + `"`
}

// noSuchUser is the answer for a user who does not exist, is blocked, has no key yet or blocked the caller, the same
// for all so the API does not tell which names have an account.
func noSuchUser(w http.ResponseWriter) {
	fail(w, http.StatusNotFound, "there is no such user, or they have not set up sync yet")
}

// lookUp finds the user named in the path, nil when there is none. Naming another user counts against the
// account's lookup limit, since the answers tell whether a name has an account.
func (s *Server) lookUp(w http.ResponseWriter, r *http.Request, user *store.User) (*store.User, bool) {
	if store.CleanName(r.PathValue("name")) == user.Name {
		return user, true
	}
	if !s.allowLookup(w, user) {
		return nil, false
	}
	other, err := s.store.UserByName(r.Context(), r.PathValue("name"))
	if errors.Is(err, store.ErrNotFound) {
		return nil, true
	}
	if err != nil {
		s.failStore(w, err)
		return nil, false
	}
	return other, true
}

// shareable finds the user named in the path whom the caller can share a deck with; it answers itself when there is
// none.
func (s *Server) shareable(w http.ResponseWriter, r *http.Request, caller *store.User) *store.User {
	other, ok := s.lookUp(w, r, caller)
	if !ok {
		return nil
	}
	if other == nil || other.Disabled || other.PublicKey == "" {
		noSuchUser(w)
		return nil
	}
	return other
}

// refused answers like for an unknown name when the other user's block applies.
func (s *Server) refused(w http.ResponseWriter, blocked bool, err error) bool {
	if err != nil {
		s.failStore(w, err)
		return true
	}
	if blocked {
		noSuchUser(w)
	}
	return blocked
}

func (s *Server) userKey(w http.ResponseWriter, r *http.Request, user *store.User) {
	other := s.shareable(w, r, user)
	if other == nil {
		return
	}
	if hidden, err := s.store.HidesKey(r.Context(), other.ID, user); s.refused(w, hidden, err) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": other.Name, "publicKey": other.PublicKey, "keyVersion": other.KeyVersion})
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

// quotaOf is what an account with its own quota (or nil) may hold in bytes, 0 for no limit.
func (s *Server) quotaOf(own *int64) int64 {
	if own != nil {
		return *own
	}
	return s.cfg.QuotaBytes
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

// full tells whether the document's owner may not store size more bytes: their own quota, or the server's when
// they have none, and what their documents hold, in one query.
func (s *Server) full(ctx context.Context, doc *store.Doc, size int64) (bool, error) {
	own, used, err := s.store.QuotaAndUsage(ctx, doc.OwnerID)
	if err != nil {
		return false, err
	}
	if quota := s.quotaOf(own); quota != 0 && used+size > quota {
		return true, nil
	}
	return false, nil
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
	if r.ContentLength > s.cfg.MaxUploadBytes {
		fail(w, http.StatusRequestEntityTooLarge, "too large")
		return
	}
	if r.ContentLength > 0 && !s.roomForSnapshot(w, r, doc, upto, r.ContentLength) {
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
	if err := s.store.Snapshot(r.Context(), doc, upto, data, s.cfg.QuotaBytes); err != nil {
		s.failStore(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// roomForSnapshot tells whether a snapshot of size bytes fits in place of the updates it replaces; it answers itself
// when not.
func (s *Server) roomForSnapshot(w http.ResponseWriter, r *http.Request, doc *store.Doc, upto, size int64) bool {
	replaced, err := s.store.UpdatesSize(r.Context(), doc, upto)
	if err != nil {
		s.failStore(w, err)
		return false
	}
	return size <= replaced || s.room(w, r, doc, size-replaced)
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
	return filepath.Join(mediaDir(s.cfg.DataDir, doc.PK), id)
}

func mediaDir(dataDir string, docPK int64) string {
	return filepath.Join(dataDir, "media", strconv.FormatInt(docPK, 10))
}

// DeleteAccount deletes an account, its documents and their images, also for the others the documents are shared
// with, and returns the documents. An image folder that cannot be removed stays noted in the database
// (store.MediaCleanups) for RemoveLeftImages to try again; the error tells which.
func DeleteAccount(ctx context.Context, st *store.Store, dataDir string, userID int64) ([]store.DeletedDoc, error) {
	return removeAccount(ctx, st, dataDir, func() ([]store.DeletedDoc, error) { return st.DeleteUser(ctx, userID) })
}

func removeAccount(ctx context.Context, st *store.Store, dataDir string, del func() ([]store.DeletedDoc, error)) ([]store.DeletedDoc, error) {
	docs, err := del()
	if err != nil {
		return nil, err
	}
	pks := make([]int64, len(docs))
	for i, d := range docs {
		pks[i] = d.PK
	}
	return docs, removeImageFolders(ctx, st, dataDir, pks)
}

// RemoveLeftImages tries again to remove the image folders of deleted documents that are still on the disk.
func RemoveLeftImages(ctx context.Context, st *store.Store, dataDir string) error {
	left, err := st.MediaCleanups(ctx)
	if err != nil {
		return err
	}
	pks := make([]int64, len(left))
	for i, c := range left {
		pks[i] = c.DocPK
	}
	return removeImageFolders(ctx, st, dataDir, pks)
}

func removeImageFolders(ctx context.Context, st *store.Store, dataDir string, pks []int64) error {
	var errs []error
	for _, pk := range pks {
		dir := mediaDir(dataDir, pk)
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, fmt.Errorf("the images of a deleted document are left in %s: %w", dir, err))
			if err := st.MediaCleanupFailed(ctx, pk, err.Error()); err != nil {
				errs = append(errs, err)
			}
			continue
		}
		if err := st.MediaCleaned(ctx, pk); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// staleUpload is how old a temporary upload file is when no upload writes to it any more, even a slow one or one cut
// off by a crash of the server.
const staleUpload = 24 * time.Hour

// removeUnlistedImages removes the image files of existing documents that the database does not list, such as one
// whose deletion was noted but whose file could not be removed then, and the temporary files of old uploads. The
// folders of deleted documents are left to RemoveLeftImages.
func (s *Server) removeUnlistedImages(ctx context.Context) error {
	folders, err := os.ReadDir(filepath.Join(s.cfg.DataDir, "media"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, folder := range folders {
		pk, err := strconv.ParseInt(folder.Name(), 10, 64)
		if err != nil || !folder.IsDir() {
			continue
		}
		if err := s.removeUnlistedOf(ctx, &store.Doc{PK: pk}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (s *Server) removeUnlistedOf(ctx context.Context, doc *store.Doc) error {
	if exists, err := s.store.DocExists(ctx, doc.PK); err != nil || !exists {
		return err
	}
	files, err := os.ReadDir(mediaDir(s.cfg.DataDir, doc.PK))
	if err != nil {
		return ignoreGone(err)
	}
	listed, err := s.store.MediaIDs(ctx, doc)
	if err != nil {
		return err
	}
	var errs []error
	for _, file := range files {
		name := file.Name()
		switch {
		case mediaPattern.MatchString(name) && !listed[name]:
			errs = append(errs, s.removeUnlisted(ctx, doc, name))
		case strings.Contains(name, ".tmp-") && isOlder(file, staleUpload):
			errs = append(errs, ignoreGone(os.Remove(filepath.Join(mediaDir(s.cfg.DataDir, doc.PK), name))))
		}
	}
	return errors.Join(errs...)
}

// removeUnlisted takes its turn with the uploads and deletions of the image, so it never removes a file an upload has
// just moved into place and is about to note.
func (s *Server) removeUnlisted(ctx context.Context, doc *store.Doc, id string) error {
	path := s.mediaPath(doc, id)
	defer s.placing.lock(path)()
	if listed, err := s.hasMedia(ctx, doc, id); err != nil || listed {
		return err
	}
	return ignoreGone(os.Remove(path))
}

func isOlder(file os.DirEntry, age time.Duration) bool {
	info, err := file.Info()
	return err == nil && time.Since(info.ModTime()) > age
}

func ignoreGone(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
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
	added, err := s.place(r.Context(), doc, id, temporary, size)
	if err != nil {
		s.failStore(w, err)
		return
	}
	if added {
		allowance.keep()
	}
	w.WriteHeader(http.StatusNoContent)
}

// place moves an uploaded image into its path and notes it; a failed one leaves no file the database does not list.
// Uploads of one image take turns, so one that fails never removes the file a parallel one is about to note, and one
// that comes second never replaces the file the first one noted.
func (s *Server) place(ctx context.Context, doc *store.Doc, id, temporary string, size int64) (bool, error) {
	path := s.mediaPath(doc, id)
	defer s.placing.lock(path)()
	if have, err := s.hasMedia(ctx, doc, id); err != nil || have {
		return false, err
	}
	if err := os.Rename(temporary, path); err != nil {
		return false, err
	}
	added, err := s.store.AddMedia(ctx, doc, id, size, s.cfg.QuotaBytes)
	if err != nil {
		s.dropUnlisted(ctx, doc, path)
	}
	return added, err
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

// dropUnlisted removes an image file the database does not list, so an upload that ran while its document was
// deleted leaves nothing behind. One that another upload stored meanwhile stays, and so does one the database cannot
// tell about. The folder goes only with its document: an upload of another image may be about to write into it.
func (s *Server) dropUnlisted(ctx context.Context, doc *store.Doc, path string) {
	if have, err := s.store.MediaIDs(ctx, doc); err != nil || have[filepath.Base(path)] {
		return
	}
	_ = os.Remove(path)
	if exists, err := s.store.DocExists(ctx, doc.PK); err == nil && !exists {
		_ = os.Remove(filepath.Dir(path))
	}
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
		failBody(w, err)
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
	invited := []store.Member{}
	if doc.Role == "owner" {
		if invited, err = s.store.Invited(r.Context(), doc); err != nil {
			s.failStore(w, err)
			return
		}
	}
	type entry struct {
		Name  string `json:"name"`
		Role  string `json:"role"`
		State string `json:"state"`
	}
	out := []entry{}
	for _, m := range members {
		out = append(out, entry{Name: m.Name, Role: m.Role, State: "member"})
	}
	for _, m := range invited {
		out = append(out, entry{Name: m.Name, Role: m.Role, State: "invited"})
	}
	writeJSON(w, http.StatusOK, out)
}

// putMember shares the document with a user, or changes their role. The body carries the role and the document's
// keys wrapped for that user. Someone who is not a member yet is invited when the app asks with ?invite=1 or the
// server requires invitations.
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
		Role     string    `json:"role"`
		Keys     []wireKey `json:"keys"`
		DeckName *string   `json:"deckName"`
	}
	if err := json.Unmarshal(data, &body); err != nil || (body.Role != "read" && body.Role != "write") {
		fail(w, http.StatusBadRequest, "the role must be read or write")
		return
	}
	deckName, ok := s.deckName(w, body.DeckName)
	if !ok {
		return
	}
	other := s.shareable(w, r, user)
	if other == nil {
		return
	}
	if other.ID == user.ID {
		fail(w, http.StatusBadRequest, "a deck cannot be shared with its owner")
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
	member, err := s.store.IsMember(r.Context(), doc, other.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	if !member {
		if blocked, err := s.store.Blocks(r.Context(), other.ID, user); s.refused(w, blocked, err) {
			return
		}
	}
	invited, err := s.store.IsInvited(r.Context(), doc, other.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	if !member && (invited || r.URL.Query().Get("invite") == "1" || s.cfg.InvitationsRequired) {
		s.invite(w, r, user, doc, other, body.Role, keys, deckName, invited)
		return
	}
	added, err := s.store.Share(r.Context(), doc, other.ID, body.Role, keys)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, http.StatusConflict, "this user has a deck of their own with the same origin")
			return
		}
		s.failStore(w, err)
		return
	}
	if added {
		s.auditInfo(r.Context(), "shared", "owner", user.Name, "doc", doc.ID, "with", other.Name, "role", body.Role)
	} else {
		s.auditInfo(r.Context(), "role changed", "owner", user.Name, "doc", doc.ID, "member", other.Name, "role", body.Role)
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
	if doc.Role != "owner" && store.CleanName(r.PathValue("name")) != user.Name {
		fail(w, http.StatusForbidden, "only the owner can end sharing with others")
		return
	}
	other, ok := s.lookUp(w, r, user)
	if !ok {
		return
	}
	if other == nil {
		fail(w, http.StatusNotFound, "not found")
		return
	}
	if err := s.endSharing(r.Context(), doc, user, other); err != nil {
		s.failStore(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// endSharing takes the user off the document, or their invitation back when the caller owns it and they are no
// member yet, and tells their apps.
func (s *Server) endSharing(ctx context.Context, doc *store.Doc, caller *store.User, other *store.User) error {
	err := s.store.Unshare(ctx, doc, other.ID)
	if errors.Is(err, store.ErrNotFound) && doc.Role == "owner" {
		if err = s.store.Uninvite(ctx, doc.PK, other.ID); err == nil {
			s.hub.invited(other.ID)
			return nil
		}
	}
	if err != nil {
		return err
	}
	s.auditInfo(ctx, "sharing ended", "doc", doc.ID, "owner", doc.Owner, "member", other.Name, "by", caller.Name)
	s.hub.tell([]int64{other.ID}, doc.ID)
	s.hub.invited(other.ID) // an open offer to take the deck over may have ended with it
	return nil
}

// deckName decodes the name of the deck, wrapped for the invited user's public key, from a request's body. nil means
// the request carries none: an invitation that exists keeps the name it has.
func (s *Server) deckName(w http.ResponseWriter, name *string) ([]byte, bool) {
	if name == nil {
		return nil, true
	}
	raw, err := base64.StdEncoding.DecodeString(*name)
	if err != nil || len(raw) == 0 || len(raw) > maxDeckNameBytes {
		fail(w, http.StatusBadRequest, "the deck name is not valid")
		return nil, false
	}
	return raw, true
}

func (s *Server) invite(w http.ResponseWriter, r *http.Request, user *store.User, doc *store.Doc, other *store.User, role string, keys []store.DocKey, deckName []byte, again bool) {
	limiterKey := strconv.FormatInt(user.ID, 10)
	counted := s.invites != nil && !again
	if counted {
		if ok, wait := s.invites.allow(limiterKey); !ok {
			setRetryAfter(w, wait)
			fail(w, http.StatusTooManyRequests, "too many invitations; try again later")
			return
		}
	}
	invited, err := s.store.Invite(r.Context(), doc, other.ID, role, keys, deckName)
	if counted && (err != nil || !invited) {
		s.invites.giveBack(limiterKey, 1)
	}
	if errors.Is(err, store.ErrConflict) {
		fail(w, http.StatusConflict, "this user has a deck of their own with the same origin")
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	if !invited {
		s.hub.tell([]int64{other.ID}, doc.ID)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.hub.invited(other.ID)
	writeJSON(w, http.StatusAccepted, map[string]string{"state": "invited"})
}

// --- invitations and blocks ---

func (s *Server) listInvitations(w http.ResponseWriter, r *http.Request, user *store.User) {
	invitations, err := s.store.Invitations(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	type entry struct {
		Doc       string `json:"doc"`
		Owner     string `json:"owner"`
		Role      string `json:"role"`
		InvitedAt int64  `json:"invitedAt"`
		DeckName  string `json:"deckName"`
	}
	out := []entry{}
	for _, i := range invitations {
		out = append(out, entry{Doc: i.DocID, Owner: i.Owner, Role: i.Role, InvitedAt: i.At, DeckName: base64.StdEncoding.EncodeToString(i.DeckName)})
	}
	writeJSON(w, http.StatusOK, out)
}

// invitation finds the caller's invitation named in the path; it answers itself when there is none.
func (s *Server) invitation(w http.ResponseWriter, r *http.Request, user *store.User) *store.Invitation {
	if !docPattern.MatchString(r.PathValue("doc")) {
		fail(w, http.StatusBadRequest, "not a document id")
		return nil
	}
	i, err := s.store.Invitation(r.Context(), user.ID, r.PathValue("owner"), r.PathValue("doc"))
	if err != nil {
		s.failStore(w, err)
		return nil
	}
	return i
}

func (s *Server) acceptInvitation(w http.ResponseWriter, r *http.Request, user *store.User) {
	i := s.invitation(w, r, user)
	if i == nil {
		return
	}
	// who else was offered the deck, to tell them when the offer is taken back by a transfer
	var alsoOffered []store.Member
	if i.Role == "owner" {
		offered, err := s.store.Invited(r.Context(), &store.Doc{PK: i.DocPK})
		if err != nil {
			s.failStore(w, err)
			return
		}
		alsoOffered = offered
	}
	if err := s.store.Accept(r.Context(), i, user.ID, s.cfg.QuotaBytes); err != nil {
		if errors.Is(err, store.ErrConflict) {
			fail(w, http.StatusConflict, "you have a deck of your own with the same origin")
			return
		}
		if errors.Is(err, store.ErrQuota) {
			storageFull(w)
			return
		}
		s.failStore(w, err)
		return
	}
	if doc, err := s.store.Doc(r.Context(), user.ID, i.DocID); err == nil {
		s.changed(r, doc)
	}
	if i.Role == "owner" {
		s.auditInfo(r.Context(), "ownership transferred", "doc", i.DocID, "from", i.Owner, "to", user.Name)
		for _, m := range alsoOffered {
			if m.UserID != user.ID {
				s.hub.invited(m.UserID)
			}
		}
	}
	s.hub.invited(user.ID)
	w.WriteHeader(http.StatusNoContent)
}

// offerOwner invites a member with write to take over the document; they become its owner when they accept the
// invitation, and the caller a member with write (feature transfer-ownership).
func (s *Server) offerOwner(w http.ResponseWriter, r *http.Request, user *store.User) {
	doc := s.doc(w, r, user, false)
	if doc == nil {
		return
	}
	if doc.Role != "owner" || doc.ID == "user" {
		fail(w, http.StatusForbidden, "only the owner of a deck can offer it")
		return
	}
	data, ok := readBody(w, r, 4<<10)
	if !ok {
		return
	}
	var body struct {
		Name     string  `json:"name"`
		DeckName *string `json:"deckName"`
	}
	if err := json.Unmarshal(data, &body); err != nil || !ValidName(store.CleanName(body.Name)) {
		fail(w, http.StatusBadRequest, "the body must name the new owner")
		return
	}
	deckName, ok := s.deckName(w, body.DeckName)
	if !ok {
		return
	}
	name := store.CleanName(body.Name)
	if name == user.Name {
		fail(w, http.StatusBadRequest, "the deck is already yours")
		return
	}
	if !s.allowLookup(w, user) {
		return
	}
	other, err := s.store.UserByName(r.Context(), name)
	if errors.Is(err, store.ErrNotFound) {
		noSuchUser(w)
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	if other.Disabled || other.PublicKey == "" {
		noSuchUser(w)
		return
	}
	// neither a block of the caller by the target nor one of the target by the caller allows the offer
	blockedByTarget, err := s.store.Blocks(r.Context(), other.ID, user)
	if err != nil {
		s.failStore(w, err)
		return
	}
	blockedByCaller, err := s.store.Blocks(r.Context(), user.ID, other)
	if err != nil {
		s.failStore(w, err)
		return
	}
	if blockedByTarget || blockedByCaller {
		noSuchUser(w)
		return
	}
	limiterKey := strconv.FormatInt(user.ID, 10)
	counted := s.invites != nil
	if counted {
		if ok, wait := s.invites.allow(limiterKey); !ok {
			setRetryAfter(w, wait)
			fail(w, http.StatusTooManyRequests, "too many invitations; try again later")
			return
		}
	}
	err = s.store.OfferOwner(r.Context(), doc, other.ID, deckName)
	if counted && err != nil {
		s.invites.giveBack(limiterKey, 1)
	}
	if errors.Is(err, store.ErrNotFound) {
		noSuchUser(w)
		return
	}
	if errors.Is(err, store.ErrConflict) {
		fail(w, http.StatusConflict, "only a member with write can take over a deck")
		return
	}
	if err != nil {
		s.failStore(w, err)
		return
	}
	s.auditInfo(r.Context(), "ownership offered", "owner", user.Name, "doc", doc.ID, "to", other.Name)
	s.hub.invited(other.ID)
	writeJSON(w, http.StatusAccepted, map[string]string{"state": "invited"})
}

func (s *Server) declineInvitation(w http.ResponseWriter, r *http.Request, user *store.User) {
	i := s.invitation(w, r, user)
	if i == nil {
		return
	}
	if err := s.store.Uninvite(r.Context(), i.DocPK, user.ID); err != nil {
		s.failStore(w, err)
		return
	}
	s.hub.invited(user.ID)
	s.hub.tell([]int64{i.OwnerID}, i.DocID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) listBlocked(w http.ResponseWriter, r *http.Request, user *store.User) {
	names, err := s.store.Blocked(r.Context(), user.ID)
	if err != nil {
		s.failStore(w, err)
		return
	}
	writeJSON(w, http.StatusOK, names)
}

// block keeps a user from finding, inviting or sharing with the caller. A name without an account is blocked the
// same way, for whoever takes it, so neither the answer nor the list tells which names have one.
func (s *Server) block(w http.ResponseWriter, r *http.Request, user *store.User) {
	name := store.CleanName(r.PathValue("name"))
	if !ValidName(name) {
		fail(w, http.StatusBadRequest, "not a user name")
		return
	}
	if name == user.Name {
		fail(w, http.StatusBadRequest, "you cannot block yourself")
		return
	}
	dropped, err := s.store.Block(r.Context(), user.ID, name)
	if err != nil {
		s.failStore(w, err)
		return
	}
	if len(dropped) > 0 {
		s.hub.invited(user.ID)
	}
	for _, i := range dropped {
		s.hub.tell([]int64{i.OwnerID}, i.DocID)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) unblock(w http.ResponseWriter, r *http.Request, user *store.User) {
	if err := s.store.Unblock(r.Context(), user.ID, r.PathValue("name")); err != nil {
		s.failStore(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
