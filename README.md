# echo-verifier

A minimal, dependency-free CLI verifier for the tamper-evident hash chain
used by the Echo Well daily journal (`echo_well.py`). Python 3.12, stdlib only.

## What it checks

Given a chain file, the verifier:

1. **Format** — every non-empty line must have exactly 4 `|`-separated fields.
2. **Genesis link** — the `prev_hash` of the first line must equal
   `sha256(GENESIS)[:16]` (the well's founding phrase; overridable with
   `--genesis`, skippable with `--genesis ""`).
3. **Chain continuity** — for every line after the first, `prev_hash` must
   equal the `new_hash` of the previous line. A mismatch is a broken link.
4. **Page contents** (only with `--pages-dir`) — for each page referenced in
   the chain, the *last* chain line for that page must match
   `sha256(file contents, utf-8)[:16]` recomputed from the actual file.
   A missing file is a gap; a differing hash is content tampering.

Exit code: `0` = chain intact, `1` = break found (the message names the line
number and the break type: broken link / page hash mismatch / missing page).

## Usage

```
python verify_chain.py <otpechatki.txt> [--pages-dir <dir>] [--genesis <text>]
```

Example:

```
python verify_chain.py F:\echo\otpechatki.txt --pages-dir F:\echo\stranicy
# цепочка цела: записей 230, страниц 7, хэши страниц сверены   (exit 0)
```

## Chain file format

One line per append event:

```
YYYY-MM-DD HH:MM|page-filename.txt|prev_hash|new_hash
```

- `hash` = first 16 hex characters of SHA-256 over the UTF-8 bytes of the
  text.
- `new_hash` = hash of the **entire page file content** at the moment this
  line was written.
- `prev_hash` = the `new_hash` of the previous line (or the genesis hash for
  the first line).
- A single page can have multiple chain lines (each append to a day's page
  adds one line). Intermediate digests of a page cannot be re-verified later,
  because the page has grown since; therefore page content is checked only
  against the last line for each page.

## What this is NOT

This is a **tamper-evident** chain, not a truth service:

- It proves that page contents have not changed **since the genesis point**,
  and that no chain line was silently edited or removed between entries.
- It does **not** prove the entries are true, honest, or meaningful. Anyone
  who controls the writer can record falsehoods from day one, and the chain
  will faithfully preserve them.
- It does not protect against an attacker who rewrites the whole chain *and*
  all pages consistently — only an external anchor (a published genesis hash,
  a mirror on separate media, a timestamping service) can rule that out.
  The chain makes such a rewrite detectable *only if* the old state is known
  somewhere else.

Honest boundary: the verifier answers "is this the same data we saw before?",
never "is this data correct?".