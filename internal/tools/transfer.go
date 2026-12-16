package tools

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"mime"
	"net/url"
	"path"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/owncloud/ocis-mcp-server/internal/client"
)

// Sizes of one base64 transfer, in decoded bytes. Both are multiples of 3, so the
// base64 of consecutive full-size parts concatenates into valid base64.
const (
	maxTransferBytes     = 3 << 20
	defaultTransferBytes = 768 << 10
)

type StartUploadInput struct {
	SpaceID string `json:"space_id" jsonschema:"Space/drive ID,required"`
	Path    string `json:"path" jsonschema:"Path of the file to create. It must not exist yet,required"`
	Size    int64  `json:"size" jsonschema:"Exact size of the complete file in bytes,required"`
}

type UploadChunkInput struct {
	UploadID string `json:"upload_id" jsonschema:"upload_id from ocis_start_upload,required"`
	Offset   int64  `json:"offset" jsonschema:"Position of this chunk in the file, i.e. next_offset of the previous call,required"`
	Content  string `json:"content" jsonschema:"Base64-encoded chunk, at most 3145728 decoded bytes. Leave empty to only query next_offset and resume,required"`
	SHA256   string `json:"sha256,omitempty" jsonschema:"Expected hex SHA-256 of the decoded chunk. Nothing is sent if it differs"`
}

type UploadProgressOutput struct {
	UploadID   string `json:"upload_id,omitempty" jsonschema:"Grants write access to this one upload until it expires, so keep it private"`
	NextOffset int64  `json:"next_offset" jsonschema:"Number of bytes oCIS has received, and the offset of the next chunk"`
	ChunkSize  int    `json:"max_chunk_size,omitempty" jsonschema:"Maximum decoded bytes per chunk"`
	Complete   bool   `json:"complete,omitempty" jsonschema:"True when the file is fully uploaded"`
	SHA256     string `json:"sha256,omitempty" jsonschema:"Hex SHA-256 of the decoded chunk"`
}

type ReplaceFileInput struct {
	SpaceID      string `json:"space_id" jsonschema:"Space/drive ID,required"`
	SourcePath   string `json:"source_path" jsonschema:"File holding the new content,required"`
	DestPath     string `json:"dest_path" jsonschema:"Existing file to replace the content of,required"`
	IfMatch      string `json:"if_match" jsonschema:"ETag of dest_path the new content is based on. Fails without writing if the file changed or is gone,required"`
	DeleteSource bool   `json:"delete_source,omitempty" jsonschema:"Move source_path to the trashbin after the replacement"`
}

func registerTransfers(s *mcp.Server, c *client.Client) {
	mcp.AddTool(s, &mcp.Tool{
		Name: "ocis_start_upload",
		Description: "Start a resumable chunked upload of a new file, for content over 3 MiB. Never overwrites: fails if the path exists. " +
			"Send the content with ocis_upload_chunk. To replace an existing large file, upload to a temporary path, then call ocis_replace_file.",
		Annotations: mutatingAnnotations(),
	}, handleStartUpload(c))

	mcp.AddTool(s, &mcp.Tool{
		Name: "ocis_upload_chunk",
		Description: "Send the next base64 chunk of an upload started with ocis_start_upload. The file appears once the last byte is received. " +
			"After a failure, call it with empty content to learn next_offset, then resume from there.",
		Annotations: mutatingAnnotations(),
	}, handleUploadChunk(c))

	mcp.AddTool(s, &mcp.Tool{
		Name: "ocis_replace_file",
		Description: "Replace the content of an existing file with the content of another file in the same space, only if its ETag still matches. " +
			"Keeps the file's ID, shares and version history. Use it to finish editing a file too large for ocis_upload_file.",
		Annotations: mutatingAnnotations(),
	}, handleReplaceFile(c))
}

func handleStartUpload(c *client.Client) mcp.ToolHandlerFor[StartUploadInput, UploadProgressOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, input StartUploadInput) (*mcp.CallToolResult, UploadProgressOutput, error) {
		if err := client.ValidateID("space_id", input.SpaceID); err != nil {
			return nil, UploadProgressOutput{}, err
		}
		if input.Size < 0 {
			return nil, UploadProgressOutput{}, fmt.Errorf("size must not be negative")
		}
		dir, name, err := splitFilePath(input.Path)
		if err != nil {
			return nil, UploadProgressOutput{}, err
		}
		st, err := client.CreateUpload(ctx, c, davPath(input.SpaceID, dir), name, input.Size, nil)
		if err != nil {
			return nil, UploadProgressOutput{}, err
		}
		return nil, UploadProgressOutput{
			UploadID: st.ID, NextOffset: st.Offset, ChunkSize: maxTransferBytes, Complete: st.Written != nil,
		}, nil
	}
}

func handleUploadChunk(c *client.Client) mcp.ToolHandlerFor[UploadChunkInput, UploadProgressOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, input UploadChunkInput) (*mcp.CallToolResult, UploadProgressOutput, error) {
		if err := client.ValidateID("upload_id", input.UploadID); err != nil {
			return nil, UploadProgressOutput{}, err
		}
		if input.Offset < 0 {
			return nil, UploadProgressOutput{}, fmt.Errorf("offset must not be negative")
		}
		if base64.StdEncoding.DecodedLen(len(input.Content)) > maxTransferBytes {
			return nil, UploadProgressOutput{}, fmt.Errorf("chunk exceeds the maximum of %d bytes", maxTransferBytes)
		}
		data, err := base64.StdEncoding.DecodeString(input.Content)
		if err != nil {
			return nil, UploadProgressOutput{}, fmt.Errorf("invalid base64 content: %w", err)
		}
		sum, err := checkSHA256(data, input.SHA256)
		if err != nil {
			return nil, UploadProgressOutput{}, err
		}

		out := UploadProgressOutput{UploadID: input.UploadID}
		if len(data) == 0 {
			out.NextOffset, _, err = client.UploadStatus(ctx, c, input.UploadID)
		} else {
			out.SHA256 = sum
			out.NextOffset, out.Complete, err = client.UploadChunk(ctx, c, input.UploadID, input.Offset, data)
		}
		if err != nil {
			return nil, UploadProgressOutput{}, err
		}
		return nil, out, nil
	}
}

func handleReplaceFile(c *client.Client) mcp.ToolHandlerFor[ReplaceFileInput, UploadFileOutput] {
	return func(ctx context.Context, req *mcp.CallToolRequest, input ReplaceFileInput) (*mcp.CallToolResult, UploadFileOutput, error) {
		if err := client.ValidateID("space_id", input.SpaceID); err != nil {
			return nil, UploadFileOutput{}, err
		}
		if err := client.ValidateID("if_match", input.IfMatch); err != nil {
			return nil, UploadFileOutput{}, err
		}
		for _, p := range []string{input.SourcePath, input.DestPath} {
			if _, _, err := splitFilePath(p); err != nil {
				return nil, UploadFileOutput{}, err
			}
		}
		src, dst := davPath(input.SpaceID, input.SourcePath), davPath(input.SpaceID, input.DestPath)
		// Compared as oCIS resolves them: "a%2Ebin" and "./a.bin" are both "a.bin".
		if canonicalPath(input.SourcePath) == canonicalPath(input.DestPath) {
			return nil, UploadFileOutput{}, fmt.Errorf("source_path and dest_path are the same file")
		}
		info, err := statFile(ctx, c, src)
		if err != nil {
			return nil, UploadFileOutput{}, fmt.Errorf("source_path: %w", err)
		}
		written, err := client.ReplaceContent(ctx, c, src, info.ETag, info.Size, dst, input.IfMatch)
		if err != nil {
			return nil, UploadFileOutput{}, err
		}
		out := UploadFileOutput{
			Success: true, Message: "file replaced", ByteLength: info.Size, ETag: written.ETag, FileID: written.FileID,
		}
		if input.DeleteSource {
			if err := deleteUnchanged(ctx, c, src, info.ETag); err != nil {
				out.Message = fmt.Sprintf("file replaced, but source_path was not deleted: %v", err)
			}
		}
		return nil, out, nil
	}
}

// deleteUnchanged moves a file to the trashbin if it still has the given ETag. oCIS
// has no conditional DELETE, so a change in the instant after the check is trashed
// too, from where it can be restored.
func deleteUnchanged(ctx context.Context, c *client.Client, davPath, etag string) error {
	info, err := statFile(ctx, c, davPath)
	if err != nil {
		return err
	}
	if !client.SameETag(info.ETag, etag) {
		return fmt.Errorf("it changed after it was copied")
	}
	return client.WebDAVDelete(ctx, c, davPath)
}

// createFile creates a file in one request, failing if it already exists.
func createFile(ctx context.Context, c *client.Client, spaceID, filePath string, data []byte) (*client.WriteResult, error) {
	dir, name, err := splitFilePath(filePath)
	if err != nil {
		return nil, err
	}
	st, err := client.CreateUpload(ctx, c, davPath(spaceID, dir), name, int64(len(data)), data)
	if err != nil {
		return nil, err
	}
	if st.Written == nil {
		return nil, fmt.Errorf("file not created: oCIS received only %d of %d bytes", st.Offset, len(data))
	}
	return st.Written, nil
}

func downloadBase64(ctx context.Context, c *client.Client, input DownloadFileInput) (DownloadFileOutput, error) {
	length := input.Length
	if length == 0 {
		length = defaultTransferBytes
	}
	if length < 0 || length > maxTransferBytes {
		return DownloadFileOutput{}, fmt.Errorf("length must be between 1 and %d", maxTransferBytes)
	}
	if input.Offset < 0 {
		return DownloadFileOutput{}, fmt.Errorf("offset must not be negative")
	}

	p := davPath(input.SpaceID, input.Path)
	info, err := statFile(ctx, c, p)
	if err != nil {
		return DownloadFileOutput{}, err
	}
	if input.IfMatch != "" && !client.SameETag(input.IfMatch, info.ETag) {
		return DownloadFileOutput{}, fmt.Errorf("the file changed: its ETag is now %s, not %s. Start reading again from offset 0", info.ETag, input.IfMatch)
	}
	if input.Offset > info.Size {
		return DownloadFileOutput{}, fmt.Errorf("offset %d is beyond the end of the file (%d bytes)", input.Offset, info.Size)
	}

	length = min(length, info.Size-input.Offset)
	fc := &client.FileContent{}
	if length > 0 { // an empty range is not expressible in HTTP
		if fc, err = client.GetRange(ctx, c, p, input.Offset, length); err != nil {
			return DownloadFileOutput{}, err
		}
		if fc.TotalSize != info.Size || !client.SameETag(fc.ETag, info.ETag) {
			return DownloadFileOutput{}, fmt.Errorf("the file changed while it was being read. Start reading again from offset 0")
		}
	}
	if length == info.Size && length > 0 {
		if err := client.VerifyChecksum(fc.Data, fc.Checksum); err != nil {
			return DownloadFileOutput{}, err
		}
	}

	sum := sha256.Sum256(fc.Data)
	out := DownloadFileOutput{
		Content:     base64.StdEncoding.EncodeToString(fc.Data),
		ContentType: bareMediaType(info.ContentType),
		Size:        len(fc.Data),
		Filename:    fileName(input.Path),
		ETag:        info.ETag,
		Checksum:    fc.Checksum,
		Encoding:    "base64",
		ByteLength:  &length,
		Offset:      &input.Offset,
		TotalSize:   &info.Size,
		SHA256:      hex.EncodeToString(sum[:]),
	}
	if end := input.Offset + length; end < info.Size {
		out.Truncated = true
		out.NextOffset = &end
	}
	return out, nil
}

// statFile returns the metadata of a file that is ready to be read.
func statFile(ctx context.Context, c *client.Client, davPath string) (*client.FileInfo, error) {
	ms, err := client.Propfind(ctx, c, davPath, "0")
	if err != nil {
		return nil, err
	}
	if len(ms.Responses) == 0 {
		return nil, fmt.Errorf("oCIS returned no metadata for the file")
	}
	info := ms.Responses[0].ToFileInfo()
	switch {
	case info.Type == "folder":
		return nil, fmt.Errorf("the path is a folder, not a file")
	case info.Type == "" || info.ETag == "":
		return nil, fmt.Errorf("the file is not ready, oCIS may still be processing it. Retry shortly")
	}
	return &info, nil
}

// splitFilePath validates a file path and splits it into its folder, still in URL
// form, and its decoded name.
func splitFilePath(p string) (dir, name string, err error) {
	if err := client.ValidatePath(p); err != nil {
		return "", "", err
	}
	dir, last := path.Split(p)
	name, err = url.PathUnescape(last)
	if err != nil {
		return "", "", fmt.Errorf("invalid path %q: write a literal %% as %%25", p)
	}
	if name == "" || name == "." || strings.Contains(name, "/") {
		return "", "", fmt.Errorf("path must name a file")
	}
	return dir, name, client.ValidatePath(name)
}

func canonicalPath(p string) string {
	if decoded, err := url.PathUnescape(p); err == nil {
		p = decoded
	}
	return path.Clean("/" + p)
}

func fileName(p string) string {
	base := path.Base(p)
	if name, err := url.PathUnescape(base); err == nil {
		return name
	}
	return base
}

func bareMediaType(ct string) string {
	if mt, _, err := mime.ParseMediaType(ct); err == nil {
		return mt
	}
	return "application/octet-stream"
}

// checkSHA256 returns data's hex SHA-256, or an error if want is set and differs.
func checkSHA256(data []byte, want string) (string, error) {
	sum := sha256.Sum256(data)
	got := hex.EncodeToString(sum[:])
	if want != "" && !strings.EqualFold(want, got) {
		return "", fmt.Errorf("sha256 mismatch: expected %s, received content has %s. Nothing was written", want, got)
	}
	return got, nil
}
