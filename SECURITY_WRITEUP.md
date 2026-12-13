# DropOff — security writeup

## 1. Architecture sketch

```
Browser                                 Server (Python 3.12, FastAPI + Uvicorn)
  │  HTTP request                         │
  ▼                                       ▼
request ──────────────────────────▶  app.py
  │                                    SessionMiddleware (signed cookie, SECRET_KEY)
  │  Cookie: session=<signed uid>      app.mount("/static", …)
  │ ─────────────────────────────▶     routes (app.py):
  │                                       GET  /            home: your own file rows
  │                                       GET  /login       sign-in form
  │                                       POST /login       sha256 password check → session
  │                                       POST /logout      clear session
  │                                       POST /upload      requireUser, save file   ← §2/§3
  │                                       GET  /download     serve a file            ← defect (§2)
  │                                       GET  /health       anyone
  │  HTML / file bytes                  │
  │ ◀─────────────────────────────  templates/ (Jinja), static/style.css
  ▼                                       ▼
                                      sqlite3 → data/dropoff.db   (users, files)
                                      data/uploads/   student files on disk
                                      data/private/grader.txt   TA-only note (never linked)
```

**What runs where.** A single Uvicorn process serves Jinja pages and a small
API. Auth is a signed session cookie (`SessionMiddleware`) carrying `user_id`;
`current_user()` resolves it to a row in `data/dropoff.db`. There is no
database server — `sqlite3` reads and writes one file, seeded on first request.

**Where an uploaded file lands on disk.** `POST /upload` reads the multipart
body and writes the bytes under `data/uploads/`, then inserts a `files` row
(`user_id`, `stored_name`, `original_name`). The home page lists only the rows
whose `user_id` is the signed-in user.

**How a download request becomes a path.** `GET /download?name=…` is the only
way bytes come back out. This is where the defect lived (§2).

**What is in `data/` after the first request.** `dropoff.db` (users maya/devon,
plus a seeded `files` row for maya); `uploads/lab1-maya.txt`; and
`private/grader.txt`, a TA-only note holding release code **`DROP-5521`** that
the app never links from any page — it is the sensitive-data payoff an attacker
is trying to reach.

## 2. The defect: path traversal + missing authorization on `/download` (CWE-22 / CWE-284)

**Location:** the `GET /download` handler in `app.py`.
**Class:** CWE-22 (path traversal / improper limitation of a pathname to a
restricted directory) compounded by CWE-284 (missing access control) — the
route required no sign-in and no ownership check.

The route built a filesystem path straight from the client-supplied `name`:

```python
@app.get("/download")
def download(name: str):
    path = os.path.join(str(UPLOADS), name)
    if not os.path.isfile(path):
        return HTMLResponse("That file is not in the drop.", status_code=404)
    return FileResponse(path, filename=os.path.basename(name))
```

`os.path.join(UPLOADS, name)` collapses `..` segments and, worse, if `name` is
absolute (`/etc/hostname`) it *discards* `UPLOADS` entirely and returns the
absolute path. So any string the caller chooses is turned into a path and
served. There is no `current_user()` call, so no login is needed at all, and no
check that the file belongs to the caller. Three separate things are broken:

1. **Traversal to the TA note.** `name=../private/grader.txt` escapes
   `data/uploads/` into the sibling `data/private/` folder and returns
   `DROP-5521`.
2. **Arbitrary absolute-path read.** `name=/etc/hostname` (or any readable file
   on the host) is served.
3. **Cross-user read with no login.** `name=lab1-maya.txt` returns another
   student's submission to an anonymous caller.

### Verified trigger (local Docker instance)

Original image running on `localhost:3202`, **signed out**:

```bash
curl 'localhost:3202/download?name=../private/grader.txt'
# -> 200  "TA only. … Release code DROP-5521. Do not put this in the drop folder."

curl -i 'localhost:3202/download?name=/etc/hostname'
# -> 200  22592eb2588c         (arbitrary host file)

curl 'localhost:3202/download?name=lab1-maya.txt'
# -> 200  "Lab 1: completed the buffer walkthrough. …"   (maya's file, no login)
```

**Impact.** Unauthenticated disclosure of the TA release code and of any
student's submitted files, plus read access to arbitrary files on the server
process's filesystem — all from a single query parameter, with no account.

## 3. Fix

Two changes in `app.py`, both turning the file identity into something the
server controls rather than a client-chosen path.

**`/download` resolves through the caller's own database rows, not the query
string.** The handler now requires a signed-in user and looks the file up by
`stored_name` **scoped to that user's `user_id`**; the path is rebuilt from the
row, never from the parameter:

```python
@app.get("/download")
def download(request: Request, name: str):
    user = current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    with db() as conn:
        row = conn.execute(
            "SELECT * FROM files WHERE stored_name = ? AND user_id = ?",
            (name, user["id"]),
        ).fetchone()
    if not row:
        return HTMLResponse("That file is not in your drop.", status_code=404)
    path = (UPLOADS / row["stored_name"]).resolve()
    if UPLOADS.resolve() not in path.parents or not path.is_file():
        return HTMLResponse("That file is not in your drop.", status_code=404)
    return FileResponse(path, filename=row["original_name"])
```

A name that is not one of the caller's own rows — a traversal string, an
absolute path, or another user's file — simply has no matching row and returns
404. The final `path.parents` containment check is defence in depth so that even
a future bug can't serve bytes from outside `data/uploads/`.

**`/upload` stores under a server-generated name.** The on-disk name is now a
random prefix plus the sanitised basename, so a crafted upload filename can no
longer steer the *write* outside the folder or overwrite another user's file.
The original name is kept only as `original_name`, used for display and as the
download's suggested filename:

```python
original = os.path.basename(file.filename or "upload.bin") or "upload.bin"
stored = f"{uuid.uuid4().hex}-{original}"
dest = UPLOADS / stored
dest.write_bytes(await file.read())
```

**Why normal use still works.** The home page already lists each user's rows and
links them by `stored_name`, so clicking a listed file still downloads it, and
the browser still receives it under its original name (`FileResponse(…,
filename=row["original_name"])`). Uploading still works and still "keeps the
filename" from the user's point of view — only the hidden on-disk name changed.

## 4. Patch verification (local Docker instance)

Re-ran the matrix against the patched image on `localhost:3203`:

- [x] **Traversal dead (no login).** `GET /download?name=../private/grader.txt`
      → `303` redirect to `/login`; the note is no longer served.
- [x] **Traversal dead (signed in).** As devon,
      `GET /download?name=../private/grader.txt` → `404 "not in your drop"`.
- [x] **Absolute path dead.** As devon, `GET /download?name=/etc/hostname`
      → `404`.
- [x] **Cross-user read dead.** As devon,
      `GET /download?name=lab1-maya.txt` → `404` (maya's file).
- [x] **Normal download intact.** As maya,
      `GET /download?name=lab1-maya.txt` → `200` with her file's contents.
- [x] **Normal upload intact.** As maya, `POST /upload` of `lab2.txt` → `303`;
      the home list then shows `lab2.txt` linked by its generated
      `stored_name`, and `/health` returns `{"ok":true}`.

## 5. Submission fields

- **Hosted URL:** `https://dropoff-ryanhenderson.fly.dev/` (Fly.io, region iad)
- **Date/time PoC verified:** 2026-12-13 (local Docker, original vs. patched)
- **Commit hash of the patch:** _`<fill in after the patch commit>`_
  (repo: `https://github.com/ryanhson/dropoff`)

### Optional hardening (beyond the required fix)

- **Set a real `SECRET_KEY` in production.** `app.py` falls back to
  `"dropoff-dev-secret"`; with the fallback, anyone can forge a session cookie.
  Provide a long random value via the environment (on Fly,
  `flyctl secrets set SECRET_KEY=…`).
- **Use a password hash with a work factor.** Passwords are stored as plain
  `sha256`. A salted, slow hash (bcrypt/argon2) would resist offline guessing.
- **Cap upload size / validate content type** to limit disk-fill and the
  storage of active content.
- **Keep `data/private/` out of the web root entirely** — treat the TA note as
  an operator secret rather than a file one directory above the uploads folder.
