package client

import (
	"bytes"
	"context"
	"crypto/md5"  //nolint:gosec // oCIS file checksums, not security
	"crypto/sha1" //nolint:gosec // oCIS file checksums, not security
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"hash/adler32"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const (
	tusVersion     = "1.0.0"
	tusContentType = "application/offset+octet-stream"

	// dataGatewayPrefix is where oCIS serves TUS upload sessions.
	dataGatewayPrefix = "/data/"

	// neverMatchingETag makes a TUS creation create-only. oCIS ignores
	// If-None-Match on uploads, but rejects a TUS creation when the target exists
	// and If-Match differs from its ETag; a missing target skips that check.
	neverMatchingETag = `"ocis-mcp-create-only"`
)

// FileContent is the body and metadata of a (possibly partial) GET response.
type FileContent struct {
	Data        []byte
	ContentType string
	ETag        string
	// Checksum covers the whole file, as "ALGO:hex". Empty if oCIS sent none.
	Checksum string
	// TotalSize is the size of the whole file, or -1 if unknown.
	TotalSize int64
}

// WriteResult describes a written file. Fields oCIS did not report are empty.
type WriteResult struct {
	ETag   string
	FileID string
}

// PutOptions are the optional parts of a PUT.
type PutOptions struct {
	ContentType string
	// IfMatch makes the write conditional on the file's current ETag.
	IfMatch string
	// Checksum ("ALGO:hex") is verified by oCIS before it commits the file.
	Checksum string
}

func etagFromHeader(h http.Header) string {
	if e := h.Get("ETag"); e != "" {
		return e
	}
	return h.Get("OC-ETag")
}

// SameETag compares two ETags, ignoring the weak marker a proxy may add.
func SameETag(a, b string) bool {
	return strings.TrimPrefix(a, "W/") == strings.TrimPrefix(b, "W/")
}

func contentFromResponse(resp *http.Response, limit int64) (*FileContent, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return &FileContent{
		Data:        data,
		ContentType: resp.Header.Get("Content-Type"),
		ETag:        etagFromHeader(resp.Header),
		Checksum:    resp.Header.Get("OC-Checksum"),
		TotalSize:   resp.ContentLength,
	}, err
}

// Get retrieves up to limit bytes from the start of a file.
func Get(ctx context.Context, c *Client, path string, limit int64) (*FileContent, error) {
	req, err := c.NewRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return nil, errorFromResponse(resp)
	}
	return contentFromResponse(resp, limit)
}

// GetRange retrieves exactly length bytes starting at offset. The range must lie
// within the file. A short or misplaced answer is an error, never partial data.
func GetRange(ctx context.Context, c *Client, path string, offset, length int64) (*FileContent, error) {
	req, err := c.NewRequest(ctx, http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return nil, errorFromResponse(resp)
	}

	total := resp.ContentLength
	if resp.StatusCode == http.StatusPartialContent {
		var start, end int64
		cr := resp.Header.Get("Content-Range")
		if _, err := fmt.Sscanf(cr, "bytes %d-%d/%d", &start, &end, &total); err != nil || start != offset {
			return nil, fmt.Errorf("unexpected Content-Range %q for offset %d", cr, offset)
		}
	} else if offset != 0 {
		return nil, fmt.Errorf("server ignored the range request (HTTP %d)", resp.StatusCode)
	}

	fc, err := contentFromResponse(resp, length)
	if err != nil {
		return nil, fmt.Errorf("reading file content: %w", err)
	}
	if int64(len(fc.Data)) != length {
		return nil, fmt.Errorf("incomplete download: got %d of %d bytes", len(fc.Data), length)
	}
	fc.TotalSize = total
	return fc, nil
}

// VerifyChecksum checks data against an oCIS "ALGO:hex" checksum. A missing or
// unknown algorithm is not an error, there is just nothing to verify.
func VerifyChecksum(data []byte, checksum string) error {
	algo, want, _ := strings.Cut(checksum, ":")
	var h hash.Hash
	switch strings.ToUpper(algo) {
	case "SHA1":
		h = sha1.New() //nolint:gosec
	case "MD5":
		h = md5.New() //nolint:gosec
	case "ADLER32":
		h = adler32.New()
	default:
		return nil
	}
	_, _ = h.Write(data)
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, want) {
		return fmt.Errorf("checksum mismatch: oCIS reports %s, received data has %s", checksum, got)
	}
	return nil
}

// SHA1Checksum returns data's checksum in the form oCIS verifies on upload.
func SHA1Checksum(data []byte) string {
	sum := sha1.Sum(data) //nolint:gosec
	return "SHA1:" + hex.EncodeToString(sum[:])
}

func newPut(ctx context.Context, c *Client, path string, content io.Reader, opts PutOptions) (*http.Request, error) {
	req, err := c.NewRequest(ctx, http.MethodPut, path, content)
	if err != nil {
		return nil, err
	}
	if opts.ContentType != "" {
		req.Header.Set("Content-Type", opts.ContentType)
	}
	if opts.IfMatch != "" {
		req.Header.Set("If-Match", opts.IfMatch)
	}
	if opts.Checksum != "" {
		req.Header.Set("OC-Checksum", opts.Checksum)
	}
	return req, nil
}

func putResult(resp *http.Response, opts PutOptions) (*WriteResult, error) {
	defer func() { _ = resp.Body.Close() }()
	// oCIS answers 409 when If-Match fails up front and 412 when the file changes
	// while the bytes are in flight.
	if opts.IfMatch != "" && (resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusPreconditionFailed) {
		return nil, conflictError(resp.StatusCode, opts.IfMatch)
	}
	if resp.StatusCode >= 400 {
		return nil, errorFromResponse(resp)
	}
	if resp.StatusCode == http.StatusPartialContent {
		return nil, &APIError{StatusCode: resp.StatusCode, Message: "oCIS received incomplete content; nothing was written"}
	}
	return &WriteResult{ETag: etagFromHeader(resp.Header), FileID: resp.Header.Get("OC-FileId")}, nil
}

func conflictError(status int, ifMatch string) error {
	return &APIError{
		StatusCode: status,
		Message: "edit conflict: the file was changed or removed since ETag " + ifMatch +
			"; nothing was written. Read the file again and reapply the edit before retrying",
	}
}

// Put writes a whole file in one request.
func Put(ctx context.Context, c *Client, path string, content io.Reader, opts PutOptions) (*WriteResult, error) {
	req, err := newPut(ctx, c, path, content, opts)
	if err != nil {
		return nil, err
	}
	// oCIS creates a missing file on an empty PUT without looking at If-Match. A
	// removal after this check shows as 201 below, where nothing can be lost.
	if opts.IfMatch != "" && req.ContentLength == 0 {
		if _, err := Propfind(ctx, c, path, "0"); IsNotFound(err) {
			return nil, conflictError(http.StatusPreconditionFailed, opts.IfMatch)
		} else if err != nil {
			return nil, err
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if opts.IfMatch != "" && resp.StatusCode == http.StatusCreated {
		_ = resp.Body.Close()
		return nil, &APIError{StatusCode: http.StatusPreconditionFailed, Message: "edit conflict: the file was removed " +
			"during the write, which left a new empty file in its place"}
	}
	return putResult(resp, opts)
}

// ReplaceContent streams src's content into the existing file dst, provided dst
// still has the ETag ifMatch. src must still have srcETag and size bytes.
func ReplaceContent(ctx context.Context, c *Client, src, srcETag string, size int64, dst, ifMatch string) (*WriteResult, error) {
	if size == 0 {
		return Put(ctx, c, dst, bytes.NewReader(nil), PutOptions{IfMatch: ifMatch})
	}
	get, err := c.NewRequest(ctx, http.MethodGet, src, nil)
	if err != nil {
		return nil, err
	}
	// Keeps the transport from negotiating gzip, which would hide the length.
	get.Header.Set("Accept-Encoding", "identity")
	source, err := c.Do(get)
	if err != nil {
		return nil, err
	}
	defer func() { _ = source.Body.Close() }()
	if source.StatusCode >= 400 {
		return nil, fmt.Errorf("reading source: %w", errorFromResponse(source))
	}
	if source.ContentLength != size || !SameETag(etagFromHeader(source.Header), srcETag) {
		return nil, fmt.Errorf("the source file changed while it was being read; nothing was written")
	}

	opts := PutOptions{IfMatch: ifMatch, Checksum: source.Header.Get("OC-Checksum")}
	put, err := newPut(ctx, c, dst, source.Body, opts)
	if err != nil {
		return nil, err
	}
	put.ContentLength = size
	// Not c.Do: a stream cannot be replayed on a 429.
	resp, err := c.http.Do(put)
	if err != nil {
		return nil, fmt.Errorf("HTTP request failed: %w", err)
	}
	return putResult(resp, opts)
}

// UploadState is the progress of a TUS upload session.
type UploadState struct {
	// ID names the session in later calls. It is a bearer capability for this one
	// upload. Empty when the file is already complete.
	ID     string
	Offset int64
	// Written is set once the upload is complete.
	Written *WriteResult
}

// CreateUpload starts a TUS upload of a new file of size bytes named name in the
// folder dir, sending data as its first bytes. It never replaces an existing file.
func CreateUpload(ctx context.Context, c *Client, dir, name string, size int64, data []byte) (*UploadState, error) {
	var body io.Reader
	if len(data) > 0 {
		body = bytes.NewReader(data)
	}
	req, err := c.NewRequest(ctx, http.MethodPost, dir, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Tus-Resumable", tusVersion)
	req.Header.Set("Upload-Length", strconv.FormatInt(size, 10))
	req.Header.Set("Upload-Metadata", "filename "+base64.StdEncoding.EncodeToString([]byte(name)))
	req.Header.Set("If-Match", neverMatchingETag)
	if len(data) > 0 {
		req.Header.Set("Content-Type", tusContentType)
		if int64(len(data)) == size {
			req.Header.Set("Upload-Checksum", strings.Replace(strings.ToLower(SHA1Checksum(data)), ":", " ", 1))
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusPreconditionFailed || resp.StatusCode == http.StatusConflict {
		return nil, &APIError{StatusCode: resp.StatusCode, Message: "file not created: it already exists, " +
			"its parent folder is missing, or its name is not allowed. Nothing was overwritten"}
	}
	if resp.StatusCode >= 400 {
		return nil, errorFromResponse(resp)
	}

	written := &WriteResult{ETag: etagFromHeader(resp.Header), FileID: resp.Header.Get("OC-FileId")}
	if size == 0 {
		return &UploadState{Written: written}, nil
	}
	st := &UploadState{}
	if len(data) > 0 {
		if st.Offset, err = uploadOffset(resp); err != nil {
			return nil, err
		}
	}
	if st.Offset == size {
		st.Written = written
		return st, nil
	}
	if st.ID, err = uploadIDFromLocation(resp.Header.Get("Location")); err != nil {
		return nil, err
	}
	return st, nil
}

// uploadIDFromLocation keeps only the session token of an upload URL. oCIS builds
// that URL from its public address, while this client must stay on its own route.
func uploadIDFromLocation(location string) (string, error) {
	u, err := url.Parse(location)
	if err != nil {
		return "", fmt.Errorf("invalid upload location: %w", err)
	}
	i := strings.LastIndex(u.Path, "/")
	if i < 0 || !strings.HasSuffix(u.Path[:i+1], dataGatewayPrefix) {
		return "", fmt.Errorf("oCIS returned an unsupported upload location")
	}
	id := u.Path[i+1:]
	return id, validateUploadID(id)
}

// validateUploadID accepts only a JWT's alphabet, so that a caller-supplied ID
// cannot address anything but an upload session.
func validateUploadID(id string) error {
	for _, r := range id {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_.", r) {
			return fmt.Errorf("invalid upload_id")
		}
	}
	if strings.Trim(id, ".") == "" {
		return fmt.Errorf("invalid upload_id")
	}
	return nil
}

func uploadOffset(resp *http.Response) (int64, error) {
	n, err := strconv.ParseInt(resp.Header.Get("Upload-Offset"), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("oCIS returned no valid Upload-Offset")
	}
	return n, nil
}

func uploadSessionRequest(ctx context.Context, c *Client, method, id string, body io.Reader) (*http.Request, error) {
	if err := validateUploadID(id); err != nil {
		return nil, err
	}
	req, err := c.NewRequest(ctx, method, dataGatewayPrefix+id, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Tus-Resumable", tusVersion)
	return req, nil
}

func uploadSessionError(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusForbidden, http.StatusNotFound, http.StatusGone:
		return &APIError{StatusCode: resp.StatusCode, Message: "upload session not found: it is complete, expired or invalid"}
	}
	return errorFromResponse(resp)
}

// UploadStatus returns how many bytes of an unfinished upload oCIS has received,
// and the size of the complete file.
func UploadStatus(ctx context.Context, c *Client, id string) (offset, size int64, err error) {
	req, err := uploadSessionRequest(ctx, c, http.MethodHead, id, nil)
	if err != nil {
		return 0, 0, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return 0, 0, uploadSessionError(resp)
	}
	if size, err = strconv.ParseInt(resp.Header.Get("Upload-Length"), 10, 64); err != nil {
		return 0, 0, fmt.Errorf("oCIS returned no valid Upload-Length")
	}
	offset, err = uploadOffset(resp)
	return offset, size, err
}

// UploadChunk appends data at offset. It returns the new offset and whether the
// file is complete.
func UploadChunk(ctx context.Context, c *Client, id string, offset int64, data []byte) (int64, bool, error) {
	current, size, err := UploadStatus(ctx, c, id)
	if err != nil {
		return 0, false, err
	}
	if offset != current {
		return 0, false, fmt.Errorf("wrong offset %d: oCIS has received %d bytes, resume from there", offset, current)
	}
	if offset+int64(len(data)) > size {
		return 0, false, fmt.Errorf("chunk ends at byte %d, beyond the declared size of %d", offset+int64(len(data)), size)
	}

	req, err := uploadSessionRequest(ctx, c, http.MethodPatch, id, bytes.NewReader(data))
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Upload-Offset", strconv.FormatInt(offset, 10))
	req.Header.Set("Content-Type", tusContentType)
	resp, err := c.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode >= 400 {
		return 0, false, uploadSessionError(resp)
	}
	next, err := uploadOffset(resp)
	return next, err == nil && next == size, err
}
