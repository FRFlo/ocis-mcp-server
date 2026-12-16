package tools

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owncloud/ocis-mcp-server/internal/client"
)

// fakeOCIS is an in-memory oCIS that reproduces how oCIS 8 really treats
// conditional writes, including where it deviates from the HTTP standard:
//   - PUT honours If-Match but ignores If-None-Match
//   - an empty PUT creates a missing file without looking at If-Match
//   - a truncated PUT is answered with 206
//   - TUS checks If-Match only at creation, and only if the target exists
//   - TUS refuses to finish a new file whose name was taken meanwhile
//   - upload URLs carry the public host
type fakeOCIS struct {
	mu         sync.Mutex
	files      map[string]*fakeFile
	uploads    map[string]*fakeUpload
	revision   int
	processing bool
	// onRequest runs before each request is handled, without the lock held.
	onRequest func(r *http.Request)
	// mangle may alter the body of a download.
	mangle func([]byte) []byte
}

type fakeFile struct {
	data   []byte
	etag   string
	folder bool
}

type fakeUpload struct {
	target string
	size   int
	data   []byte
}

func (f *fakeOCIS) write(p string, data []byte) string {
	f.revision++
	etag := fmt.Sprintf("%q", fmt.Sprintf("rev%d", f.revision))
	f.files[p] = &fakeFile{data: bytes.Clone(data), etag: etag}
	return etag
}

func (f *fakeOCIS) put(p string, data []byte) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.write(p, data)
}

func (f *fakeOCIS) remove(p string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.files, p)
}

func (f *fakeOCIS) content(p string) ([]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	file, ok := f.files[p]
	if !ok {
		return nil, false
	}
	return file.data, true
}

func sha1Hex(data []byte) string {
	sum := sha1.Sum(data)
	return hex.EncodeToString(sum[:])
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func (f *fakeOCIS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.onRequest != nil {
		f.onRequest(r)
	}
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()

	if _, _, ok := r.BasicAuth(); !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if id, ok := strings.CutPrefix(r.URL.Path, "/data/"); ok {
		f.serveUpload(w, r, id, body)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/dav/spaces/s1")
	file := f.files[p]

	switch r.Method {
	case "PROPFIND":
		if file == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		status, kind := "200 OK", ""
		if f.processing {
			status = "425 TOO EARLY"
		}
		if file.folder {
			kind = "<d:collection/>"
		}
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = fmt.Fprintf(w, `<d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns"><d:response><d:href>%s</d:href><d:propstat><d:prop>
			<d:resourcetype>%s</d:resourcetype><oc:size>%d</oc:size><d:getcontenttype>%s</d:getcontenttype><d:getetag>%s</d:getetag>
			</d:prop><d:status>HTTP/1.1 %s</d:status></d:propstat></d:response></d:multistatus>`,
			r.URL.EscapedPath(), kind, len(file.data), fakeMIME(p), file.etag, status)

	case http.MethodGet:
		if file == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		data, status := file.data, http.StatusOK
		if rng := r.Header.Get("Range"); rng != "" {
			var from, to int
			if _, err := fmt.Sscanf(rng, "bytes=%d-%d", &from, &to); err != nil || from >= len(data) {
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			to = min(to, len(data)-1)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, to, len(data)))
			data, status = data[from:to+1], http.StatusPartialContent
		}
		if f.mangle != nil {
			data = f.mangle(bytes.Clone(data))
		}
		w.Header().Set("Content-Type", fakeMIME(p)+"; charset=UTF-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("ETag", file.etag)
		w.Header().Set("OC-Checksum", "SHA1:"+sha1Hex(file.data))
		w.WriteHeader(status)
		_, _ = w.Write(data)

	case http.MethodPut:
		if file == nil && len(body) == 0 {
			w.Header().Set("ETag", f.write(p, nil))
			w.WriteHeader(http.StatusCreated)
			return
		}
		if im := r.Header.Get("If-Match"); im != "" && (file == nil || file.etag != im) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if int64(len(body)) != r.ContentLength {
			w.WriteHeader(http.StatusPartialContent)
			return
		}
		if sum, ok := strings.CutPrefix(r.Header.Get("OC-Checksum"), "SHA1:"); ok && sum != sha1Hex(body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("ETag", f.write(p, body))
		w.Header().Set("OC-FileId", "id-of-"+p)
		w.WriteHeader(http.StatusNoContent)

	case http.MethodPost:
		f.createUpload(w, r, p, body)

	case http.MethodDelete:
		delete(f.files, p)
		w.WriteHeader(http.StatusNoContent)

	default:
		w.WriteHeader(http.StatusNotImplemented)
	}
}

func (f *fakeOCIS) createUpload(w http.ResponseWriter, r *http.Request, dir string, body []byte) {
	name64, _ := strings.CutPrefix(r.Header.Get("Upload-Metadata"), "filename ")
	name, err := base64.StdEncoding.DecodeString(name64)
	size, sizeErr := strconv.Atoi(r.Header.Get("Upload-Length"))
	if err != nil || sizeErr != nil || r.Header.Get("Tus-Resumable") != "1.0.0" {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	target := path.Join(dir, string(name))
	if file := f.files[target]; file != nil && r.Header.Get("If-Match") != "" && r.Header.Get("If-Match") != file.etag {
		w.WriteHeader(http.StatusPreconditionFailed)
		return
	}
	if size == 0 {
		f.write(target, nil)
		w.WriteHeader(http.StatusCreated)
		return
	}
	id := fmt.Sprintf("eyJ.session-%d.sig_", len(f.uploads))
	f.uploads[id] = &fakeUpload{target: target, size: size, data: body}
	w.Header().Set("Location", "https://cloud.example.com/data/"+id)
	if len(body) > 0 {
		w.Header().Set("Upload-Offset", strconv.Itoa(len(body)))
		if len(body) == size && !f.finishUpload(w, id) {
			return
		}
	}
	w.WriteHeader(http.StatusCreated)
}

func (f *fakeOCIS) finishUpload(w http.ResponseWriter, id string) bool {
	up := f.uploads[id]
	delete(f.uploads, id)
	if f.files[up.target] != nil {
		w.WriteHeader(http.StatusConflict)
		return false
	}
	w.Header().Set("ETag", f.write(up.target, up.data))
	return true
}

func (f *fakeOCIS) serveUpload(w http.ResponseWriter, r *http.Request, id string, body []byte) {
	up := f.uploads[id]
	if up == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodHead:
		w.Header().Set("Upload-Offset", strconv.Itoa(len(up.data)))
		w.Header().Set("Upload-Length", strconv.Itoa(up.size))
	case http.MethodPatch:
		if r.Header.Get("Upload-Offset") != strconv.Itoa(len(up.data)) {
			w.WriteHeader(http.StatusConflict)
			return
		}
		up.data = append(up.data, body...)
		w.Header().Set("Upload-Offset", strconv.Itoa(len(up.data)))
		if len(up.data) == up.size && !f.finishUpload(w, id) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

func fakeMIME(p string) string {
	switch path.Ext(p) {
	case ".txt":
		return "text/plain"
	case ".png":
		return "image/png"
	}
	return "application/octet-stream"
}

// newTransferEnv connects an MCP client to the server's file tools, so that tests
// exercise the same schemas and JSON that Executor and other clients see.
func newTransferEnv(t *testing.T) (*fakeOCIS, *mcp.ClientSession) {
	t.Helper()
	fake := &fakeOCIS{
		files:   map[string]*fakeFile{"/docs": {folder: true, etag: `"dir"`}},
		uploads: map[string]*fakeUpload{},
	}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)

	server := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	registerFiles(server, client.New(newTestConfig(srv.URL)))
	st, ct := mcp.NewInMemoryTransports()
	if _, err := server.Connect(t.Context(), st, nil); err != nil {
		t.Fatal(err)
	}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return fake, session
}

type args map[string]any

// call invokes a tool in space s1 and returns its structured output, or the text
// of its error.
func call(t *testing.T, s *mcp.ClientSession, tool string, in args) (map[string]any, string) {
	t.Helper()
	in = maps.Clone(in)
	if tool != "ocis_upload_chunk" {
		in["space_id"] = "s1"
	}
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: in})
	if err != nil {
		return nil, err.Error()
	}
	if res.IsError {
		return nil, res.Content[0].(*mcp.TextContent).Text
	}
	raw, _ := json.Marshal(res.StructuredContent)
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out, ""
}

func mustCall(t *testing.T, s *mcp.ClientSession, tool string, in args) map[string]any {
	t.Helper()
	out, errText := call(t, s, tool, in)
	if errText != "" {
		t.Fatalf("%s: %s", tool, errText)
	}
	return out
}

func wantError(t *testing.T, s *mcp.ClientSession, tool string, in args, want string) {
	t.Helper()
	if _, errText := call(t, s, tool, in); !strings.Contains(errText, want) {
		t.Errorf("%s error = %q, want it to contain %q", tool, errText, want)
	}
}

func wantContent(t *testing.T, fake *fakeOCIS, p string, want []byte) {
	t.Helper()
	if got, ok := fake.content(p); !ok || !bytes.Equal(got, want) {
		t.Errorf("%s holds %d bytes (exists=%v), want %d bytes", p, len(got), ok, len(want))
	}
}

func b64(data []byte) string { return base64.StdEncoding.EncodeToString(data) }

// binaryFixture is n deterministic bytes covering every value, so never valid UTF-8.
func binaryFixture(n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(i*7 + i>>8)
	}
	return data
}

func TestBinaryRoundTrip(t *testing.T) {
	for name, data := range map[string][]byte{
		"docs/pixel.png":    append([]byte("\x89PNG\r\n\x1a\n\x00\xff"), binaryFixture(5000)...),
		"docs/notes.txt":    []byte("héllo\r\nwörld\n"),
		"docs/empty.bin":    {},
		"docs/q?#50 é.bin":  binaryFixture(10),
		"docs/100%25 x.bin": binaryFixture(10),
	} {
		for _, createOnly := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s create_only=%v", name, createOnly), func(t *testing.T) {
				fake, s := newTransferEnv(t)
				up := mustCall(t, s, "ocis_upload_file", args{
					"path": name, "content": b64(data), "base64": true, "create_only": createOnly, "sha256": sha256Hex(data),
				})
				if up["byte_length"] != float64(len(data)) || up["sha256"] != sha256Hex(data) {
					t.Errorf("upload output = %v", up)
				}
				filename := strings.Replace(path.Base(name), "%25", "%", 1)
				wantContent(t, fake, "/docs/"+filename, data)

				down := mustCall(t, s, "ocis_download_file", args{"path": name, "base64": true})
				for key, want := range map[string]any{
					"content": b64(data), "encoding": "base64", "filename": filename, "content_type": fakeMIME(filename),
					"byte_length": float64(len(data)), "total_size": float64(len(data)), "offset": 0.0,
					"sha256": sha256Hex(data), "truncated": false, "next_offset": nil,
				} {
					if down[key] != want {
						t.Errorf("%s = %v, want %v", key, down[key], want)
					}
				}
				if len(data) > 0 && down["checksum"] != "SHA1:"+sha1Hex(data) {
					t.Errorf("checksum = %v", down["checksum"])
				}
				if down["etag"] == nil {
					t.Error("missing etag")
				}
			})
		}
	}
}

// The default text mode must keep its original fields and additionally offer the
// ETag a safe edit needs.
func TestTextDownloadThenConditionalEdit(t *testing.T) {
	fake, s := newTransferEnv(t)
	etag := fake.put("/a.txt", []byte("one"))
	down := mustCall(t, s, "ocis_download_file", args{"path": "a.txt"})
	for key, want := range map[string]any{
		"content": "one", "content_type": "text/plain; charset=UTF-8", "size": 3.0, "truncated": false,
		"etag": etag, "filename": "a.txt", "encoding": nil,
	} {
		if down[key] != want {
			t.Errorf("%s = %v, want %v", key, down[key], want)
		}
	}

	up := mustCall(t, s, "ocis_upload_file", args{"path": "a.txt", "content": "two", "if_match": down["etag"]})
	wantContent(t, fake, "/a.txt", []byte("two"))
	// The ETag returned by a write is good for the next one.
	mustCall(t, s, "ocis_upload_file", args{"path": "a.txt", "content": "three", "if_match": up["etag"]})
	wantContent(t, fake, "/a.txt", []byte("three"))

	fake.put("/b.png", []byte("\x89PNG\xff"))
	down = mustCall(t, s, "ocis_download_file", args{"path": "b.png"})
	if c := down["content"].(string); !strings.HasPrefix(c, "[Binary file, 5 bytes") {
		t.Errorf("binary placeholder changed: %q", c)
	}
}

func TestConflictsNeverOverwrite(t *testing.T) {
	fake, s := newTransferEnv(t)
	stale := fake.put("/a.bin", []byte("original"))
	theirs := []byte("their edit")
	fake.put("/a.bin", theirs)

	wantError(t, s, "ocis_upload_file", args{"path": "a.bin", "content": "mine", "if_match": stale}, "edit conflict")
	wantError(t, s, "ocis_upload_file", args{"path": "a.bin", "content": "", "if_match": stale}, "edit conflict")
	wantError(t, s, "ocis_upload_file", args{"path": "a.bin", "content": "mine", "create_only": true}, "already exists")
	wantError(t, s, "ocis_upload_file", args{"path": "a.bin", "content": "", "create_only": true}, "already exists")
	wantError(t, s, "ocis_start_upload", args{"path": "a.bin", "size": 4}, "already exists")
	wantContent(t, fake, "/a.bin", theirs)

	// A conditional edit must not resurrect a deleted file.
	for _, content := range []string{"mine", ""} {
		wantError(t, s, "ocis_upload_file", args{"path": "gone.bin", "content": content, "if_match": stale}, "edit conflict")
	}
	if _, ok := fake.content("/gone.bin"); ok {
		t.Error("conditional write created a missing file")
	}

	// Removed between the existence check and an empty write: reported, not a success.
	etag := fake.put("/b.bin", []byte("x"))
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodPut {
			fake.remove("/b.bin")
		}
	}
	wantError(t, s, "ocis_upload_file", args{"path": "b.bin", "content": "", "if_match": etag}, "edit conflict")
	fake.onRequest = nil

	// Without a condition, uploading still overwrites as it always did.
	mustCall(t, s, "ocis_upload_file", args{"path": "a.bin", "content": "mine"})
	wantContent(t, fake, "/a.bin", []byte("mine"))
}

func TestRangeReads(t *testing.T) {
	fake, s := newTransferEnv(t)
	data := binaryFixture(2*defaultTransferBytes + 100)
	fake.put("/big.bin", data)

	// Following next_offset yields parts whose base64 simply concatenates.
	var joined strings.Builder
	in := args{"path": "big.bin", "base64": true}
	parts := 0
	for {
		part := mustCall(t, s, "ocis_download_file", in)
		joined.WriteString(part["content"].(string))
		parts++
		if part["next_offset"] == nil {
			break
		}
		if part["truncated"] != true {
			t.Error("partial content not marked truncated")
		}
		in["offset"], in["if_match"] = part["next_offset"], part["etag"]
	}
	if parts != 3 || joined.String() != b64(data) {
		t.Errorf("got %d parts, content equal: %v", parts, joined.String() == b64(data))
	}

	part := mustCall(t, s, "ocis_download_file", args{"path": "big.bin", "base64": true, "offset": 1000, "length": 7})
	if part["content"] != b64(data[1000:1007]) || part["next_offset"] != 1007.0 || part["total_size"] != float64(len(data)) {
		t.Errorf("range = %v", part)
	}
	if end := mustCall(t, s, "ocis_download_file", args{"path": "big.bin", "base64": true, "offset": len(data)}); end["byte_length"] != 0.0 {
		t.Errorf("read at end of file = %v", end)
	}

	// The file changes between two parts.
	fake.put("/big.bin", data)
	wantError(t, s, "ocis_download_file", in, "the file changed")
}

func TestChunkedUpload(t *testing.T) {
	fake, s := newTransferEnv(t)
	data := binaryFixture(maxTransferBytes + 1234)
	up := mustCall(t, s, "ocis_start_upload", args{"path": "docs/big é.bin", "size": len(data)})
	id := up["upload_id"]
	if up["next_offset"] != 0.0 || up["max_chunk_size"] != float64(maxTransferBytes) {
		t.Fatalf("start = %v", up)
	}

	first := data[:maxTransferBytes]
	chunk := mustCall(t, s, "ocis_upload_chunk", args{"upload_id": id, "offset": 0, "content": b64(first), "sha256": sha256Hex(first)})
	if chunk["next_offset"] != float64(maxTransferBytes) || chunk["complete"] == true {
		t.Fatalf("first chunk = %v", chunk)
	}
	if _, ok := fake.content("/docs/big é.bin"); ok {
		t.Error("file visible before the upload is complete")
	}

	// A chunk whose answer got lost is sent again, then the caller resumes.
	wantError(t, s, "ocis_upload_chunk", args{"upload_id": id, "offset": 0, "content": b64(first)}, "resume from there")
	wantError(t, s, "ocis_upload_chunk", args{"upload_id": id, "offset": maxTransferBytes, "content": b64(binaryFixture(1235))}, "beyond the declared size")
	status := mustCall(t, s, "ocis_upload_chunk", args{"upload_id": id, "offset": 0, "content": ""})
	last := mustCall(t, s, "ocis_upload_chunk", args{"upload_id": id, "offset": status["next_offset"], "content": b64(data[maxTransferBytes:])})
	if last["complete"] != true {
		t.Errorf("last chunk = %v", last)
	}
	wantContent(t, fake, "/docs/big é.bin", data)
	wantError(t, s, "ocis_upload_chunk", args{"upload_id": id, "offset": 0, "content": ""}, "upload session not found")

	if empty := mustCall(t, s, "ocis_start_upload", args{"path": "empty.bin", "size": 0}); empty["complete"] != true {
		t.Errorf("empty upload = %v", empty)
	}

	// Someone else creates the target while the chunks are in flight.
	up = mustCall(t, s, "ocis_start_upload", args{"path": "raced.bin", "size": 4})
	fake.put("/raced.bin", []byte("theirs"))
	wantError(t, s, "ocis_upload_chunk", args{"upload_id": up["upload_id"], "offset": 0, "content": b64([]byte("mine"))}, "conflict")
	wantContent(t, fake, "/raced.bin", []byte("theirs"))
}

func TestReplaceFile(t *testing.T) {
	fake, s := newTransferEnv(t)
	data := binaryFixture(5 << 20)
	etag := fake.put("/big.bin", []byte("v1"))
	fake.put("/new.part", data)

	in := args{"source_path": "new.part", "dest_path": "big.bin", "if_match": etag, "delete_source": true}
	out := mustCall(t, s, "ocis_replace_file", in)
	wantContent(t, fake, "/big.bin", data)
	if _, ok := fake.content("/new.part"); ok {
		t.Error("source not deleted")
	}
	if out["etag"] == nil || out["etag"] == etag || out["byte_length"] != float64(len(data)) {
		t.Errorf("output = %v", out)
	}

	// A stale ETag keeps both the target and the source.
	fake.put("/new.part", []byte("v3"))
	wantError(t, s, "ocis_replace_file", in, "edit conflict")
	wantContent(t, fake, "/big.bin", data)
	wantContent(t, fake, "/new.part", []byte("v3"))

	// So does a target changed by someone else right before the write.
	in["if_match"] = out["etag"]
	var once sync.Once
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodPut {
			once.Do(func() { fake.put("/big.bin", []byte("theirs")) })
		}
	}
	wantError(t, s, "ocis_replace_file", in, "edit conflict")
	wantContent(t, fake, "/big.bin", []byte("theirs"))
	fake.onRequest = nil

	// Content damaged on the way is refused by the checksum.
	in["if_match"] = fake.put("/big.bin", []byte("v4"))
	fake.mangle = func(b []byte) []byte { b[0] ^= 1; return b }
	wantError(t, s, "ocis_replace_file", in, "400")
	wantContent(t, fake, "/big.bin", []byte("v4"))
	fake.mangle = nil

	fake.put("/new.part", nil)
	mustCall(t, s, "ocis_replace_file", in)
	wantContent(t, fake, "/big.bin", nil)

	// A source edited after it was copied is kept.
	fake.put("/new.part", []byte("copied"))
	in["if_match"] = fake.put("/big.bin", []byte("v5"))
	fake.onRequest = func(r *http.Request) {
		if r.Method == http.MethodPut {
			fake.put("/new.part", []byte("newer"))
		}
	}
	if out := mustCall(t, s, "ocis_replace_file", in); !strings.Contains(out["message"].(string), "not deleted") {
		t.Errorf("message = %v", out["message"])
	}
	fake.onRequest = nil
	wantContent(t, fake, "/big.bin", []byte("copied"))
	wantContent(t, fake, "/new.part", []byte("newer"))

	// The same file under another spelling must not be replaced and then deleted.
	for _, alias := range []string{"/big.bin", "./big.bin", "big%2Ebin", "%62ig.bin"} {
		wantError(t, s, "ocis_replace_file", args{"source_path": alias, "dest_path": "big.bin", "if_match": "x", "delete_source": true}, "same file")
	}
	wantError(t, s, "ocis_replace_file", args{"source_path": "a", "dest_path": "b", "if_match": " "}, "if_match is required")
}

func TestTransferIntegrity(t *testing.T) {
	fake, s := newTransferEnv(t)
	fake.put("/a.bin", []byte("0123456789"))
	for want, mangle := range map[string]func([]byte) []byte{
		"checksum mismatch":   func(b []byte) []byte { b[3] ^= 1; return b },
		"incomplete download": func(b []byte) []byte { return b[:4] },
	} {
		fake.mangle = mangle
		wantError(t, s, "ocis_download_file", args{"path": "a.bin", "base64": true}, want)
	}
	fake.mangle = nil

	wrong := sha256Hex([]byte("something else"))
	wantError(t, s, "ocis_upload_file", args{"path": "a.bin", "content": "new", "sha256": wrong}, "sha256 mismatch")
	up := mustCall(t, s, "ocis_start_upload", args{"path": "b.bin", "size": 3})
	wantError(t, s, "ocis_upload_chunk", args{"upload_id": up["upload_id"], "offset": 0, "content": b64([]byte("new")), "sha256": wrong}, "sha256 mismatch")
	wantContent(t, fake, "/a.bin", []byte("0123456789"))
}

func TestTransferRejectsBadInput(t *testing.T) {
	fake, s := newTransferEnv(t)
	fake.put("/a.bin", []byte("data"))
	tooBig := b64(make([]byte, maxTransferBytes+1))
	for _, tt := range []struct {
		tool string
		in   args
		want string
	}{
		{"ocis_download_file", args{"path": "a.bin", "base64": true, "length": maxTransferBytes + 1}, "length must be"},
		{"ocis_download_file", args{"path": "a.bin", "base64": true, "length": -1}, "length must be"},
		{"ocis_download_file", args{"path": "a.bin", "base64": true, "offset": -1}, "must not be negative"},
		{"ocis_download_file", args{"path": "a.bin", "base64": true, "offset": 5}, "beyond the end"},
		{"ocis_download_file", args{"path": "a.bin", "offset": 1}, "require base64"},
		{"ocis_download_file", args{"path": "docs", "base64": true}, "folder"},
		{"ocis_download_file", args{"path": "missing", "base64": true}, "not found"},
		{"ocis_upload_file", args{"path": "a.bin", "content": "not base64!", "base64": true}, "invalid base64"},
		{"ocis_upload_file", args{"path": "a.bin", "content": "YWJ", "base64": true}, "invalid base64"},
		{"ocis_upload_file", args{"path": "a.bin", "content": "x", "create_only": true, "if_match": "x"}, "mutually exclusive"},
		{"ocis_upload_file", args{"path": "docs/", "content": "x", "create_only": true}, "must name a file"},
		{"ocis_start_upload", args{"path": "b", "size": -1}, "must not be negative"},
		{"ocis_start_upload", args{"path": "%2e%2e", "size": 1}, "path traversal"},
		{"ocis_start_upload", args{"path": "x%2Fy", "size": 1}, "must name a file"},
		{"ocis_start_upload", args{"path": "100%", "size": 1}, "%25"},
		{"ocis_upload_chunk", args{"upload_id": "a.b.c", "offset": 0, "content": "%%%"}, "invalid base64"},
		{"ocis_upload_chunk", args{"upload_id": "a.b.c", "offset": 0, "content": tooBig}, "exceeds the maximum"},
		{"ocis_upload_chunk", args{"upload_id": "a.b.c", "offset": -1, "content": ""}, "must not be negative"},
		{"ocis_upload_chunk", args{"upload_id": "a.b.c", "offset": 0, "content": ""}, "upload session not found"},
		{"ocis_upload_chunk", args{"upload_id": "../graph/v1.0/me", "offset": 0, "content": ""}, "invalid upload_id"},
		{"ocis_upload_chunk", args{"upload_id": "https://evil.example/x", "offset": 0, "content": ""}, "invalid upload_id"},
		{"ocis_upload_chunk", args{"upload_id": "..", "offset": 0, "content": ""}, "invalid upload_id"},
	} {
		wantError(t, s, tt.tool, tt.in, tt.want)
	}
	wantContent(t, fake, "/a.bin", []byte("data"))

	fake.processing = true
	wantError(t, s, "ocis_download_file", args{"path": "a.bin", "base64": true}, "still be processing")
}

func TestUploadReportsIncompleteWrite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusPartialContent)
	}))
	defer srv.Close()
	_, _, err := handleUploadFile(client.New(newTestConfig(srv.URL)))(t.Context(), nil,
		UploadFileInput{SpaceID: "s1", Path: "a", Content: "x"})
	if err == nil || !strings.Contains(err.Error(), "incomplete") {
		t.Errorf("err = %v, want an incomplete write error", err)
	}
}
