# Binary files, safe edits and large transfers

| Goal | Tool |
|---|---|
| Read exact bytes, whole or in parts | `ocis_download_file` with `base64=true` |
| Write a file of up to about 3 MiB | `ocis_upload_file` |
| Create a larger file | `ocis_start_upload`, then `ocis_upload_chunk` |
| Replace a larger file | Upload to a temporary path, then `ocis_replace_file` |

All of them use the server's configured oCIS URL and credential. Chunks go to that
same URL too, even when oCIS advertises a different public address.

## Reading

`ocis_download_file` with `base64=true` returns `content` (base64), `filename`,
`content_type`, `byte_length`, `sha256` (of the returned bytes), `checksum` (of the
whole file, from oCIS), `etag`, `offset` and `total_size`. While `next_offset` is
present, there is more to read: call again with `offset=next_offset` and
`if_match=etag`, so that a file changed halfway is an error and not a mix of two
versions.

### Executor

Emit the download as a file by mapping it to a `ToolFile`. Executor's sandbox
cannot decode base64, and does not need to:

```ts
const ocis = tools.ocis_mcp_server.user.myConnection; // your connection's address
const r = await ocis.ocis_download_file({ space_id, path: "docs/logo.png", base64: true });
if (!r.ok) return r.error;
const f = r.data.structuredContent;
emit({
  _tag: "ToolFile",
  name: f.filename,
  mimeType: f.content_type,
  encoding: "base64",
  data: f.content,
  byteLength: f.byte_length,
});
```

To join parts, concatenate their `content`. This is valid base64 as long as `length`
is left at its default or is a multiple of 3. `byteLength` is then `total_size`.

To store a `ToolFile` from another tool, pass `content: file.data, base64: true`.

## Writing safely

`ocis_upload_file` overwrites by default. To prevent losing someone else's change:

- **Edit:** pass the `etag` you read as `if_match`. If the file was changed, moved or
  deleted since, the call fails with `edit conflict` and writes nothing. Read the
  file again and reapply the edit; do not just retry with the new ETag.
- **Create:** pass `create_only=true`. The call fails if the path exists.

A successful write returns the new `etag`, usable for the next edit. Pass `sha256` to
have the decoded content verified before anything is sent. oCIS additionally verifies
a SHA-1 that the server sends with each whole-file write.

## Large files

```ts
const CHUNK = 4194304; // base64 characters, i.e. 3145728 bytes
let up = (await ocis.ocis_start_upload({ space_id, path: "video.mp4", size: file.byteLength })).data.structuredContent;
const upload_id = up.upload_id;
for (let i = 0; i < file.data.length; i += CHUNK) {
  const r = await ocis.ocis_upload_chunk({ upload_id, offset: up.next_offset, content: file.data.slice(i, i + CHUNK) });
  if (!r.ok) return r.error;
  up = r.data.structuredContent;
}
return up.complete;
```

After an interruption, `ocis_upload_chunk` with empty `content` returns the
`next_offset` to resume from.

Chunked uploads only create files. To replace an existing one, upload to a temporary
path in the same space, then call `ocis_replace_file` with the target's `etag` as
`if_match`. The target keeps its ID, shares and version history.

## Limits

- One download part or upload chunk holds at most 3 MiB (3145728 bytes); a download
  part defaults to 768 KiB. `ocis_upload_file` has no limit of its own, but the whole
  base64 content passes through the MCP client, so use chunks above 3 MiB.
- Text downloads still return at most 100 KiB, and flag it with `truncated`. Never
  write a truncated text back.
- Each request to oCIS, including the whole copy done by `ocis_replace_file`, must
  finish within `OCIS_MCP_HTTP_TIMEOUT` (default 30s). Raise it for very large files.
- A chunked upload checks each chunk's `sha256` if given, but not the whole file.
  Compare `checksum` from a later download if you need that.
- An `upload_id` grants write access to its one upload until oCIS expires it (24
  hours by default). Unfinished uploads cannot be cancelled, they expire.
- oCIS derives the MIME type from the file name and ignores `content_type`.
- Right after an upload oCIS may still be processing a file, for example scanning it
  for viruses. Reading it then fails with a message to retry.
- `delete_source` keeps a source that changed after it was copied. oCIS has no
  conditional delete, so a change in the instant before the deletion ends up in the
  trashbin.
- If a file is deleted at the very moment its content is replaced with nothing, the
  call reports an `edit conflict`, but an empty file is left behind.
- `if_match` takes one ETag exactly as returned, quotes included. `*` is not supported
  by oCIS and always conflicts.
- In paths, write a literal `%` as `%25`.
