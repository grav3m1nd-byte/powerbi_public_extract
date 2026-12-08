# pbi_public_extract

A single-file, dependency-free client for **publish-to-web** Power BI reports. Given only
the public viewer URL, it rediscovers the same data-plane endpoints the report's own
viewer uses, then reads the model schema, enumerates the report's visuals, and runs the
queries behind them — returning the underlying rows as JSON previews or CSV.

> [!WARNING]
> **Authorized testing only.** Run this solely against reports that are in scope for an
> engagement you are authorized to perform. "Publish to web" exposes a report to anyone
> with the link, with no authentication; this tool automates reading what that setting
> already makes public. You are responsible for staying within scope and the law.

---

## Why it exists

When a report is shared with **Publish to web (public)**, Power BI serves the data behind
every visual to anonymous callers. The web viewer bootstraps itself entirely from the
`?r=` token in the URL. This tool reproduces that bootstrap so a tester can quickly assess
what a public report actually exposes — not just what the visuals happen to show, but the
full model schema and the rows reachable through it.

## How it works

Everything is derived from the report's own viewer; nothing is guessed.

1. **`GET /view?r=<r>`** — the `r` token is `base64url(JSON)`; its `k` field is the
   `X-PowerBI-ResourceKey`. The viewer HTML also exposes `resolvedClusterUri`, `requestId`
   and `telemetrySessionId`. The data-plane host is the cluster URI with `-redirect`
   rewritten to `-api`.
2. **`GET {cluster}/public/reports/{key}/modelsAndExploration`** — yields the model id,
   dataset id, report id, the inline table schema (when present), and every page's
   visuals with their embedded queries. When the inline schema is absent, the tool falls
   back to **`POST {cluster}/public/reports/conceptualschema`** for the full column list.
3. **`POST {cluster}/public/reports/querydata`** — runs a query and returns the rows,
   which the tool decodes from Power BI's DataShapeResult (DSR) wire format.

A HAR capture is only needed as a fallback, for when the viewer page or payload has
changed shape (see [HAR fallback](#har-fallback)).

## Requirements

- **Python 3.8+**, standard library only. No `pip install` step.
- `brotli` is used automatically **if present**, but is optional; the tool works without it.

## Install

```bash
curl -O https://example.com/pbi_public_extract.py   # or clone the repo
chmod +x pbi_public_extract.py
```

## Quick start

```bash
# What does this public report expose?
python3 pbi_public_extract.py info   "https://app.powerbi.com/view?r=eyJrIjoi..."
python3 pbi_public_extract.py schema "https://app.powerbi.com/view?r=eyJrIjoi..."

# See the report's pages and the visuals on each
python3 pbi_public_extract.py structure "https://app.powerbi.com/view?r=eyJrIjoi..."

# Pull every row of a table to CSV
python3 pbi_public_extract.py query "https://app.powerbi.com/view?r=eyJrIjoi..." \
    --entity "Staff Listing" --columns '*' --count 0 --all --out staff.csv
```

## Commands

| Command      | What it does |
|--------------|--------------|
| `decode`     | Decode the `r=` token to its resource key / tenant id. No network. |
| `info`       | Bootstrap and print the resolved ids, cluster and counts. |
| `schema`     | List every table and column (falls back to columns referenced by visuals). |
| `visuals`    | List each visual and the entities/columns its query projects. |
| `structure`  | Report → pages → visuals tree. `--raw` dumps the raw payload layout; `--json` emits the tree. |
| `query`      | Build and run one query; print a preview and/or write CSV. |
| `dump`       | Run every visual's query (or one whole `--entity`) to one CSV each. |
| `discover`   | Group candidate resource keys by tenant and optionally validate them (see [below](#discovering-keys-by-tenant)). |
| `tenant`     | List a tenant's publish-to-web reports (and their resource keys) via the authenticated Power BI Admin API (see [below](#enumerating-a-tenant-authenticated)). |
| `replay`     | Fallback: resend `querydata` requests captured in a HAR. |
| `har-schema` | Fallback: extract the schema from a `modelsAndExploration` captured in a HAR. |

### Global options (every command)

| Flag | Effect |
|------|--------|
| `-v`, `--verbose` | Progress messages to stderr. |
| `-d`, `--debug`   | Wire-level diagnostics (method/URL/status/size/timing, cluster resolution, DSR dialect, pagination) to stderr, plus full tracebacks on error. Implies `-v`. |
| `--proxy URL`     | Route all HTTP(S) through this proxy, e.g. `http://127.0.0.1:8080`. Applies to every request (viewer page, `modelsAndExploration`, `conceptualschema`, `querydata`). |
| `--insecure`      | Skip TLS verification — needed when an intercepting proxy (Burp/ZAP/mitmproxy) presents its own CA. Use only against an interception endpoint you control. |
| `--format {text,table,json}` | Output format for every command. `text` (default) is the human view each command already prints; `table` renders the command's primary data as an aligned ASCII table; `json` emits it as JSON. |

`--format` controls how each command's **primary output** is rendered:

| Command | `--format table` / `json` renders |
|---------|-----------------------------------|
| `decode`, `info` | the field/value pairs |
| `schema`, `har-schema` | `(table, column, type)` rows (or `(entity, column)` from the visual fallback) |
| `visuals` | one row per visual: index, title, id, query count, entities, selects |
| `structure` | one row per visual across all pages (tree stays the default `text` view) |
| `query`, `replay` | the result rows — `table` as a grid, `text`/`json` as one JSON object per row |
| `dump` | a summary of the CSVs written (files are always written regardless of format) |
| `discover`, `tenant` | the grouped keys / report listing |

Table cells are capped at 60 chars (120 for field/value pairs) with an ellipsis so one wide
value can't break alignment. The legacy `--json` flag on `structure`, `discover` and `tenant`
still works and is equivalent to `--format json`.

All human-readable logging goes to **stderr**, so **stdout stays clean** for data — row
previews, CSV paths and `--format json`/`--json` output can be piped without noise.

### URL-command options

Available on `info`, `schema`, `visuals`, `structure`, `query`, `dump`:

| Flag | Effect |
|------|--------|
| `--cluster URL`     | Override the data-plane host (skip HTML scraping). |
| `--no-cache`        | Ignore the cached bootstrap for this report. |
| `--save-raw DIR`    | Save every raw `modelsAndExploration` / `conceptualschema` body to `DIR`. |
| `--show-request`    | Echo the exact method/URL/headers/body of each request sent. |
| `--save-request DIR`| Write each request as a JSON record under `DIR` (reusable via `query --query-file`). |
| `--save-response DIR`| Write each `querydata` response body (raw DSR / `ValueDicts` / `DM0`) as JSON under `DIR`, for offline decoding of dictionary-encoded columns. |
| `--resource-key KEY`| Use `KEY` as `X-PowerBI-ResourceKey` instead of the `r=` value (also enables secure/undecodable embeds). |
| `--model-id ID`     | Use `ID` as the `modelId` (e.g. a value lifted from a HAR). |

An identity override (`--resource-key` / `--model-id`) bypasses the cache so it never
reads or writes a context keyed by the decoded value.

### `query` options

| Flag | Effect |
|------|--------|
| `--entity T`, `--table T` | Table/entity to query. |
| `--columns LIST` | Comma-separated columns, or `*` for all (default `*`). |
| `--visual N`     | Run visual `N`'s own query instead (ids come from `visuals` / `structure`). |
| `--query-file F` | Send a raw JSON body verbatim (e.g. one saved with `--save-request`). |
| `--count N`      | Max rows to fetch. **`0` = every row** (auto-paginates). Default `1000`. |
| `--preview N`    | Rows to print (default `5`; ignored with `--all`). |
| `--all`          | Print every fetched row, no preview truncation. |
| `--out FILE`     | Write **all** fetched rows to this CSV. |
| `--pii`          | Scan the fetched values and keep **only** columns carrying PII, showing **only** the cells that are themselves valid PII. Samples `--count` rows; pair with `--columns '*'` to scan the whole entity. |
| `--pii-kinds LIST` | Comma list of kinds to scan, or `all` (default). See the kind table below. |
| `--pii-threshold FRAC` | Optional: require this share of a column's non-empty values to match before keeping it (default `0.0` = keep any column that has PII). |
| `--pii-min-matches N`  | Min absolute matching values to keep a column (default `1`). |
| `--pii-raw`      | Keep every cell of the flagged columns instead of blanking the non-PII values and dropping empty rows. |
| `--evidence`     | Redact PII in place for reports — show only a non-identifying fragment of each value. Keeps **every** row and column; combine with `--pii` to also restrict to the PII columns. |
| `--pii-no-name`  | Don't attach the entity's name column to each PII row. |
| `--no-nulls`     | Drop all-null columns and omit null/empty fields from the output rows (and the CSV's dead columns). Keeps every row. |
| `--drop-coded-rows` | Drop rows whose every value is a bare integer (unresolved Power BI dictionary code) — keep only rows with at least one real value. |

#### How `--pii`, `--evidence` and `--no-nulls` combine

- `--pii` — **extraction**: restrict the output to the PII columns, show only valid-PII cells, drop rows with no PII, attach the owner's name.
- `--evidence` — **redaction**: keep every row and column, mask any PII value in place. Narrows to PII columns only when combined with `--pii`.
- `--no-nulls` — **cleanup**: keep every row, drop all-null columns, omit null fields. Composes with either of the above.

So `query … --evidence --no-nulls` pulls the whole table, masks any PII, and strips nulls — without dropping non-PII rows.

**`--drop-coded-rows`** removes rows that are *entirely* unresolved dictionary codes (every
field a bare integer), e.g. the first rows of a report whose string columns haven't been
decoded. **Caveat:** those integers are real values behind a dictionary index — dropping
the row discards real data, not empties. Prefer `--save-response` + a decoder fix to
*resolve* them; use `--drop-coded-rows` only when you just want the already-decoded rows.

#### Name attribution

When `--pii` keeps a row, it also pulls in the entity's **name column** (any column whose
name is `Name`, `Full Name`, `Employee Name`, …) as a leading context column, so each
emitted row shows *whose* PII it is. The name column is never blanked and never keeps a row
on its own — only rows that carry real subject PII (email/phone/SSN/…) are emitted, each
with its owner's name. Under `--evidence` the name is masked to initials (`J*** N****`).
Pass `--pii-no-name` to drop it. Matching is done on the column name alone, so a repeated
entity prefix (`Staff Listing - MF West Region.`) is never mistaken for a name column.

#### `--evidence` masking

For a report you want to prove exposure without reproducing the data. Each kind reveals
only a fragment, surrounding text intact, so a masked value still demonstrates the leak:

| Kind | Masked form |
|------|-------------|
| `ssn` | `XXX-XX-6789` (last 4) |
| `email` | `jo************@hud.gov` (first 2 of local part, domain kept) |
| `phone` | `XXX-XXX-6604` (last 4 digits) |
| `credit_card` | `XXXX XXXX XXXX 1111` (last 4) |
| `iban` | `GB82XXXXXXXXXXXXXX5432` (country/check + last 4) |
| `ip` | `192.168.x.x` (network only) |
| `mac` | `00:1A:2B:XX:XX:XX` (OUI only) |
| `nino` | `ABXXXXXXC` (digits masked) |
| `passport` / `drivers_license` | last 4 chars |
| `dob` | `1985-XX-XX` (year only) |
| `address` | `XXX Baker Street` (house number masked) |
| `geo` | `28.x, -82.x` (coarsened) |
| `name` | `J*** N****` (initials) |

`--evidence` works with `--out` (the CSV is redacted too) and with `--pii-raw` (every cell
kept, PII cells redacted in place).

#### `--pii` detection

Detection is **value-based** and works at two levels:

- **Column level** — each sampled cell is tested by a per-kind matcher, and a column is
  kept when it has at least `--pii-min-matches` matching values (and, if set, a match share
  `>= --pii-threshold`). A column named `phone`/`email` whose cells are all integer codes or
  nulls is therefore **not** kept, because nothing in it matches. The column **name never
  keeps a column on its own** — it only scopes the name-gated kinds (`dob`, `passport`,
  `drivers_license`, `name`, whose values are too generic to stand alone).
- **Value level** — within the kept columns, every cell that is not itself valid PII (an
  integer dictionary code, a null, a placeholder) is blanked, and rows left with no PII in
  any column are dropped. So the output contains only real emails/phones/etc., not the
  codes around them. Pass `--pii-raw` to keep every cell instead.

> **Note on integer "codes".** Power BI dictionary-encodes string columns: the row stream
> carries integer indices into per-column `ValueDicts`, and the dictionary name (`DN`) for
> each column is declared in the DSR's inline `S` descriptor (keyed by the column's
> `G`-name), not in `descriptor.Select`. The decoder reads `DN` from there and resolves both
> the row-object (`C` + `R`/`Ø` bitmasks) and flat-stream dialects, so a column that would
> otherwise show `0,1,2,…` comes back as its real values. If you ever still see raw codes,
> capture the body with `--save-response` and open an issue with the `dsr` block.

Matchers use structural validation, not just shape, to keep false positives down:

| Kind | Detection |
|------|-----------|
| `email` | Address with a dotted TLD (`@handle`, `user@host` don't match). |
| `phone` | A phone-shaped run of 7–15 digits; a bare integer only at 10–11 digits. SSN/date/decimal shapes are excluded so they don't bleed into phone. |
| `ssn` | US `AAA-GG-SSSS` with area/group/serial validity rules. |
| `credit_card` | 13–19 digits, **Luhn-valid**, plausible brand IIN (2–6). |
| `iban` | Country + check digits + BBAN, **mod-97 valid**. |
| `ip` | Valid IPv4 (octets 0–255) or IPv6 (parsed, not just shaped). |
| `mac` | `xx:xx:xx:xx:xx:xx` / `xx-xx-...` hardware address. |
| `nino` | UK National Insurance number (valid prefix letters). |
| `address` | Street address (house number — optional letter — + name + suffix). |
| `geo` | In-range `lat, long` coordinate pair. |
| `dob`* | Column named DOB/birth + a date value. |
| `passport`* | Column named passport + a 6–9 char alphanumeric id. |
| `drivers_license`* | Column named licence/DL + a 5–20 char alphanumeric id. |
| `name`* | Column named name + a person-name-shaped value. |

\* Name-gated: these values are too generic to stand alone, so the kind fires only when
the **column name** matches, corroborated by at least one value. Scope a run with e.g.
`--pii-kinds email,phone,ssn,credit_card`.

### `dump` options

`--entity/--table`, `--count`, `--out DIR` (default `pbi_dump`), `--delay SECONDS`
(sleep between queries, default `0.5`).

## Examples

```bash
# Decode just the key (offline), e.g. to confirm a copied URL isn't truncated
python3 pbi_public_extract.py decode "https://app.powerbi.com/view?r=eyJrIjoi..."

# Verbose bootstrap
python3 pbi_public_extract.py info "<url>" -v

# Pick specific columns, see the exact request, and debug the wire
python3 pbi_public_extract.py query "<url>" \
    --entity Customers --columns CustomerName,Email --count 5000 --show-request -d

# Everything a table holds, fully paginated, printed and saved
python3 pbi_public_extract.py query "<url>" --entity Customers --columns '*' \
    --count 0 --all --out customers.csv

# Find and extract only the PII columns (emails + phones) of an entity
python3 pbi_public_extract.py query "<url>" --entity Customers --columns '*' \
    --pii --count 0 --all --out customers_pii.csv

# Redacted evidence for a report (masked values, CSV redacted too)
python3 pbi_public_extract.py query "<url>" --entity Customers --columns '*' \
    --evidence --count 0 --all --out customers_pii_redacted.csv

# Capture the raw querydata response to inspect the DSR / ValueDicts encoding
python3 pbi_public_extract.py query "<url>" --entity Customers --columns '*' \
    --save-response ./raw

# Stricter PII flagging: a column must be >=90% matching values
python3 pbi_public_extract.py query "<url>" --entity Customers --columns '*' \
    --pii --pii-threshold 0.9

# Re-run one visual's own query by index
python3 pbi_public_extract.py query "<url>" --visual 3 --out visual3.csv

# Dump every visual to its own CSV
python3 pbi_public_extract.py dump "<url>" --out dump/

# Route every request through an intercepting proxy (e.g. Burp) and trust its CA
python3 pbi_public_extract.py query "<url>" --entity Customers --columns '*' \
    --proxy http://127.0.0.1:8080 --insecure -d

# Use a key + modelId lifted from a HAR, with the cluster given explicitly
python3 pbi_public_extract.py query "<url>" \
    --resource-key 'a6d6b471-...' --model-id 733100 \
    --cluster https://wabi-us-gov-iowa-api.analysis.usgovcloudapi.net \
    --entity "Staff Listing" --columns '*' --count 0
```

## Discovering keys by tenant

> [!NOTE]
> **You cannot enumerate a tenant's resource keys from the tenant id.** The data plane is
> keyed by the resource key itself; there is no "list reports for tenant X" endpoint, and
> the keys are random, unguessable GUIDs. `discover` does **not** brute-force or enumerate.

What it does instead: publish-to-web URLs are public and get indexed, shared and embedded,
and the **tenant id is encoded inside each `r=` token** (`t`). So you collect candidate
`view?r=` URLs by OSINT, then `discover` decodes each one, groups them by tenant (or filters
to `--tenant`), and optionally confirms which are live.

Collect candidates with search dorks and crawling, e.g.:

```
site:app.powerbi.com/view "Acme Corp"
site:app.powerbigov.us/view <agency name>
```

Then feed them in — from arguments, a file, a scraped page, or stdin:

```bash
# Decode a handful of URLs and group them by tenant
python3 pbi_public_extract.py discover "https://app.powerbi.com/view?r=..." "https://app.powerbi.com/view?r=..."

# Read a list (one URL/key per line), keep only one tenant, and validate each
python3 pbi_public_extract.py discover --from-file urls.txt --tenant 615524c5-22e9-4bcd-a893-1180a53fc7b2 --validate

# Scrape an org page for embedded report links, then validate and save to CSV
python3 pbi_public_extract.py discover --from-url https://acme.example/dashboards --validate --out keys.csv

# Pipe from another tool
cat harvested.txt | python3 pbi_public_extract.py discover --stdin --tenant <id>
```

`discover` options: `--from-file F`, `--from-url U`, `--stdin`, `--tenant ID`, `--validate`
(bootstrap each key; bare keys need `--cluster`), `--no-cache`, `--json`, `--out FILE`.
Undecodable candidates (secure/AAD embeds, junk) are counted and skipped.

## Enumerating a tenant (authenticated)

`discover` only ever sees the keys you feed it. To list **every** publish-to-web report in
a tenant — the complete set, not just what OSINT surfaced — there is exactly one supported
path: the authenticated **Power BI Admin REST API**
(`admin/widelySharedArtifacts/publishedToWeb`). It requires a bearer token for a
Fabric/Power BI administrator (or an app with `Tenant.Read.All`); there is no anonymous
equivalent. `tenant` calls it, pages the full result, and decodes the resource key from
each report's view URL where the admin response includes one.

```bash
# List the whole tenant (the token's own tenant)
python3 pbi_public_extract.py tenant --token "$PBI_ADMIN_TOKEN"

# US-gov cloud, filter to one tenant id, save to CSV
python3 pbi_public_extract.py tenant --token "$TOK" --cloud gov \
    --tenant 615524c5-22e9-4bcd-a893-1180a53fc7b2 --out tenant.csv

# Inspect the raw admin payload
python3 pbi_public_extract.py tenant --token "$TOK" --raw
```

`tenant` options: `--token BEARER` (required), `--cloud {commercial,gov,china}`,
`--api-base URL` (override), `--tenant ID` (filter), `--raw`, `--out FILE`. A report whose
admin record carries no view URL is listed with its key marked *not in admin list* —
retrieve that report's embed code to obtain the key. Obtain the admin token through your
own authorized Azure AD / Power BI sign-in; this tool does not perform the OAuth flow.

## Output

- **Row previews** print to stdout as one JSON object per row by default; `--format table`
  prints an aligned grid and `--format json` keeps the JSON objects.
- **CSV** (`--out`) always contains *every* fetched row, regardless of `--preview` or `--format`.
- **`--format table`/`json`** (or the legacy `--json` on `structure`/`discover`/`tenant`)
  renders each command's primary data as a table or JSON for further processing.

## Caching

Each successful bootstrap is cached under `~/.cache/pbi_public/<resource-key>.json` so
repeated commands against the same report skip the viewer/schema round-trips. Use
`--no-cache` to force a refresh; identity overrides and `--cluster` bypass the cache
automatically. `structure --raw` needs the live payload, so run it with `--no-cache` if
the report is already cached.

## HAR fallback

If Power BI changes the viewer page or payload shape and the URL path stops working,
capture a HAR from a logged-in browser session (DevTools → Network → "Save all as HAR")
and reuse the real requests:

```bash
python3 pbi_public_extract.py har-schema --har capture.har      # schema from the capture
python3 pbi_public_extract.py replay     --har capture.har --out dump/   # replay queries
```

`replay` accepts `--no-cookie` to strip `Cookie`/`Authorization` headers (public reports
need neither), plus `--preview` / `--all` / `--show-request` / `--save-request`.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `r= payload is not JSON - secure (AAD) embeds do not decode offline` | The report is a **secure** embed, not publish-to-web. If you have a key, pass `--resource-key` (and usually `--cluster`). |
| `403` with an empty body | You're on the `-redirect` host; the tool retries the `-api` host automatically. If it persists, pass `--cluster` with the `-api` form. |
| `401` + `UnableToFindKeyInDBorCacheException` | Wrong cluster, or the key is expired/unpublished. |
| `could not determine the cluster host` | The viewer page didn't expose `resolvedClusterUri`. Supply `--cluster`. |
| `no inline table schema` | Expected for many reports; the tool requests `conceptualschema`, then falls back to the columns the visuals reference. Run `schema` to see what was found. |
| Rows look like raw dicts, or counts seem wrong | Capture one response with `--save-raw` and open an issue — the DSR dialect may need a tweak. |
| Nothing recognisable in the payload | Run `structure --raw --no-cache` to dump the real layout. |

Add `-d/--debug` to any command to see exactly which requests are sent and how the server
responds.

## Limitations

- **Schema completeness** depends on the report. `conceptualschema` gives the full column
  list when available; otherwise only columns the visuals actually use are recovered.
- **Pagination** for very large tables (`--count 0`) follows the server's DSR restart
  token; it stops safely if the token repeats or a page errors, returning what it gathered.
- Works only for **public "publish to web"** reports — not secure/organizational embeds,
  which require authentication this tool does not perform.

## Legal & ethics

This tool reads data that the report owner has already published publicly. It performs no
authentication bypass and no exploitation. Even so, only use it against targets you are
explicitly authorized to test, respect the scope and rules of your engagement, and handle
any extracted data according to your agreement and applicable law.

## License

MIT. See the header of `pbi_public_extract.py`.
