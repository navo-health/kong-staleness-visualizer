# kong-staleness

Intelligent per-service staleness analyser for Kong declarative YAML repositories.

Answers the question: **when was this specific Kong service last meaningfully changed?**
Not "when was the file last touched" — that's almost always wrong.

---

## Install

```bash
pip install pyyaml
```

That is the only dependency. Python 3.8+ required.

---

## Usage

```bash
# Output to stdout
python kong_staleness.py /path/to/your/kong-repo

# Write to file (with summary printed to terminal)
python kong_staleness.py /path/to/your/kong-repo --output report.json

# With custom config and verbose logging
python kong_staleness.py /path/to/your/kong-repo \
  --config kong_staleness_config.json \
  --output report.json \
  --verbose

# Include services that have been deleted from the repo
python kong_staleness.py /path/to/your/kong-repo --include-deleted

# Disable bulk commit detection (treat all commits equally)
python kong_staleness.py /path/to/your/kong-repo --no-bulk-detection
```

The JSON output feeds directly into the kong-visualizer UI.

---

## How it works

### 1. Full diff scan (not stop-early)

The script walks every commit that touched a YAML file, oldest to newest, and
compares adjacent commit pairs. This correctly handles **reverts**:

```
2021  service added        hash: a1b2
2022  route added          hash: c3d4   ← changed
2023  route reverted       hash: a1b2   ← changed again (back to original)
```

A stop-early approach would report "last modified 2021". This tool correctly
reports 2023, because the service was actively touched even though the hash
returned to an earlier value.

### 2. Content-hash per service (not per file)

Each service is extracted from the YAML, normalised into a canonical form, and
SHA-256 hashed independently. Only the bytes of *that service's definition*
contribute to its hash.

This means:
- Another service changing in the same file → no hash change for unrelated services
- Service shifting position in the file → no hash change (position isn't hashed)
- Key reordering / whitespace / comments → no hash change (normalised away)

### 3. Noise field exclusion

Fields that carry no signal about whether a service is meaningfully different
are stripped before hashing:

| Excluded (noise)                          | Kept (signal)                           |
|-------------------------------------------|-----------------------------------------|
| `id`, `created_at`, `updated_at`          | `host`, `protocol`, `port`, `path`      |
| `tags`, `description`, `comment`          | `routes[].methods`, `routes[].paths`    |
| `ws_id`, `_info`                          | `routes[].protocols`, `strip_path`      |
| `plugins[].consumer`, `plugins[].route`   | `plugins[].name`, `plugins[].config`    |

All exclusion lists are configurable in `kong_staleness_config.json`.

### 4. Cross-file service identity

Services are tracked by **name** across the entire repo, not by `(file, name)`.

If `auth-service` moves from `teams/platform/gateway.yaml` to
`shared/services.yaml`, it is correctly treated as the same service — not as
a deletion and re-creation. The move is recorded in the audit trail but does
not reset the staleness clock.

### 5. Bulk commit detection

Reformats, mass-tag operations, and deck migrations are automatically detected
and excluded from staleness calculations. A commit is classified as bulk if
any of the following are true:

**Heuristic 1 — Fraction of services changed**
If a single commit modifies ≥ 60% of all known services (and at least 5), it
is almost certainly not meaningful per-service activity.

**Heuristic 2 — Subject line keywords**
Commits whose message contains keywords like `reformat`, `fmt`, `lint`,
`prettier`, `bump deck`, `migrate`, `add tags`, `chore:` etc. are flagged
regardless of how many services changed.

**Heuristic 3 — Identical fields changed**
If every changed service had exactly the same field(s) modified (e.g. all had
`tags` added), it is a mass operation and excluded.

Bulk commits are recorded in each service's audit trail with type
`bulk_skipped` — they are visible in the output but do not update
`contentLastCommit`.

### 6. Kong schema normalisation

Handles Kong declarative config across schema versions:

- `services[].routes[]` nested format (deck v1/v2/v3)
- Top-level `routes[]` with `service_name` reference (older format)
- Top-level `routes[]` with `service.name` reference
- `url: "http://host:port/path"` expanded to `host`/`protocol`/`port`/`path`
- `apis[]` format (Kong < 0.15, pre-deck era)
- Global plugin files (no services key — tracked as `__global__` entry)

---

## Output format

```json
{
  "generatedAt": "2024-03-15T10:00:00+00:00",
  "repoPath": "/path/to/repo",
  "totalCommitsScanned": 847,
  "bulkCommitsDetected": 3,
  "bulkCommitShas": ["a1b2c3d4", "..."],
  "stats": {
    "total": 42,
    "fresh": 12,
    "aging": 8,
    "stale": 11,
    "dead": 9,
    "deleted": 2
  },
  "services": [
    {
      "name": "auth-service",
      "currentFile": "teams/platform/gateway.yaml",
      "isDeleted": false,

      "contentLastCommit": "2024-01-08T14:22:00+00:00",
      "contentLastCommitSha": "a3f9c1b2",
      "contentLastAuthor": "alice@example.com",
      "fileLastCommit": "2024-03-01T09:00:00+00:00",

      "contentAgeDays": 67,
      "fileAgeDays": 14,
      "driftDays": 53,
      "driftReason": "file modified by changes to other services in the same file; this service's content-hash was stable",

      "staleness": "aging",
      "fileNaiveStaleness": "fresh",

      "hash": "a3f9c1b2d8e4",
      "host": "auth-backend.internal",
      "protocol": "http",
      "port": 8080,
      "routes": [...],
      "plugins": [...],
      "fileHistory": ["teams/platform/gateway.yaml"],

      "totalChanges": 7,
      "bulkCommitsSkipped": 1,
      "changes": [
        {
          "date": "2024-01-08T14:22:00+00:00",
          "commit": "a3f9c1b2",
          "author": "alice@example.com",
          "type": "modified",
          "fields": ["routes", "plugins"],
          "from_file": "teams/platform/gateway.yaml",
          "to_file": "teams/platform/gateway.yaml"
        }
      ]
    }
  ]
}
```

---

## Configuration

Copy `kong_staleness_config.json` and adjust:

```json
{
  "service_noise_fields": ["id", "created_at", "tags", "..."],
  "route_noise_fields":   ["id", "name", "..."],
  "plugin_noise_fields":  ["id", "consumer", "..."],

  "bulk_threshold":  0.60,
  "bulk_min_services": 5,
  "skip_bulk_for_staleness": true,

  "yaml_patterns":  ["**/*.yaml", "**/*.yml"],
  "exclude_paths":  [".github", "test"],

  "thresholds": {
    "fresh": 60,
    "aging": 180,
    "stale": 365
  }
}
```

### Tuning bulk detection for your repo

If your repo has frequent large but meaningful changes:
- Raise `bulk_threshold` to 0.80 or higher
- Raise `bulk_min_services` to 10

If your repo is small (< 20 services), bulk detection by fraction is less
reliable. Use `--no-bulk-detection` and rely on subject-line keywords only
(the script still applies keyword heuristics when fraction-based is disabled).

---

## Known limitations

**Squash merges** — if PRs are squashed, you lose commit granularity. A squash
of 20 commits looks like one commit touching multiple services. Staleness dates
are correct as a worst-case bound but may be coarser than reality.

**Initial import commit** — if the repo was bootstrapped by importing existing
config in one large commit, all services will show that date as their earliest
known change. This is unavoidable without external history. The `changes` array
in the output will contain a single `created` entry for all services with the
same date, which you can use to detect and annotate in the UI.

**Service name collisions** — if two different teams have services with the
same name in different files, cross-file tracking will merge them. Service
names should be globally unique in a Kong cluster anyway; if they aren't in
your repo, set `"cross_file_tracking": false` in config (then services are
keyed by `filepath:name` instead).
