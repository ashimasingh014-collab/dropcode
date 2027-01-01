# Dropcode
Share files up to 500 MB with temporary codes. Uploads are chunked and resumable.

## Setup
Requires Node.js 22.13+ (built-in SQLite). No packages to install.

    node server.js     # http://localhost:3000
    node test.js       # end-to-end checks

Settings (environment): `PORT`, `DATA_DIR`, `CHUNK_SIZE` (bytes, default 5 MiB; don't change with unfinished uploads), `COOKIE_SECURE=1`.

**Other devices:** uploading needs HTTPS or localhost (browser hashing requires it). Deploy behind an HTTPS reverse proxy or tunnel with `COOKIE_SECURE=1`. Downloading works over plain HTTP, but that is unencrypted.

## Technical decisions
| Choice | Why | Cost |
|---|---|---|
| Own multipart protocol, modeled on S3 (start, put parts, complete) | Runs without cloud setup | One server, local disk; S3 with presigned part URLs is the path to scale |
| SHA-256 of every part sent at start | Verifies each part; identifies identical content for resume and dedupe | The file is read once before upload begins |
| Parts written to a temp file, then renamed | A part is either complete or absent | No fsync; parts are re-verified at assembly |
| 3 parallel parts, exponential backoff | Only failed parts are resent | A failed part restarts from zero |
| SQLite and plain Node | Small and easy to audit | Synchronous queries; rate limits and locks live in one process |
| Downloads need only the code | Recipients need no account | Anyone holding the code can download |
| HTTP Range and ETag | Interrupted downloads can resume | Browser support for resuming varies |

## Security
- Passwords use scrypt. Session tokens are random, stored hashed, and sent in HttpOnly, SameSite=Strict cookies.
- Changes require a custom header (CSRF). Every file operation checks ownership.
- Codes are 10 characters from 32 symbols (about 50 bits), and code lookups are rate limited per IP.
- Files are stored under random IDs and always downloaded as attachments.

## Edge cases
| Case | Behavior |
|---|---|
| Connection drops | Retries up to 8 times; after that, press Upload again |
| Page closed or reloaded | Choose the same file; stored parts are skipped |
| Same part or "complete" sent twice | No duplicate work; concurrent completes share one assembly |
| Same name and size, different content | Different hashes, so a separate upload |
| Same file and name uploaded again | Existing record and code are reused |
| File edited during upload | Checksum mismatch; choose it again |
| Revoke or expiry during a download | New requests (including resumes) fail; the running transfer finishes |
| New code | Old code stops working; revoked or expired files become shareable again |
| Quota | 2 GB per user, counting unfinished uploads |
| Cleanup (hourly) | Unfinished uploads after 24 h; files 7 days after expiry |

## Known limitations
- Assembly temporarily needs about twice the file's size on disk, and there is no global disk limit.
- A delete during assembly can leave a `.tmp` file or return a server error.
- Behind a reverse proxy, all clients share one rate limit (forwarded IPs are not trusted).
- Sharing codes appear in download URLs, so proxy logs can record them.
- History shows downloads started, not finished, and the latest 100 events.
- No password reset, malware scanning, or end-to-end encryption.
- A part slower than the 4-minute timeout is retried, so very slow links can fail.
