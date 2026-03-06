#!/usr/bin/env python3
"""
kong-staleness.py
─────────────────
Intelligent per-service staleness analyser for Kong declarative YAML repositories.

Approach
────────
• Full diff scan  — compares every commit to its predecessor (catches reverts)
• Content-hash    — normalised, field-filtered SHA-256 per service object
• Cross-file      — tracks service identity by name across file moves/renames
• Bulk detection  — reformats / migrations flagged and excluded from staleness
• Schema-aware    — normalises Kong deck v1/v2/v3 to a canonical structure
• Configurable    — which fields count as signal vs noise

Usage
─────
  python kong_staleness.py /path/to/kong/repo [options]
  python kong_staleness.py /path/to/kong/repo --output report.json
  python kong_staleness.py /path/to/kong/repo --config myconfig.json --verbose
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import subprocess
import sys
from collections import defaultdict
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

try:
    import yaml
except ImportError:
    sys.exit("PyYAML is required:  pip install pyyaml")

log = logging.getLogger("kong-staleness")

# ── Default configuration ──────────────────────────────────────────────────────

DEFAULT_CONFIG: Dict[str, Any] = {
    # Fields stripped from service objects before hashing.
    # These carry no signal about whether a service is meaningfully changed.
    "service_noise_fields": [
        "id",
        "created_at",
        "updated_at",
        "tags",
        "comment",
        "_comment",
        "description",
        "ws_id",
        "_info",
    ],
    # Fields stripped from route objects before hashing.
    "route_noise_fields": [
        "id",
        "created_at",
        "updated_at",
        "tags",
        "name",       # route names are organisational, not functional
        "service",    # back-reference to parent
    ],
    # Fields stripped from plugin objects before hashing.
    # Note: plugin `config` is intentionally kept — that IS the signal.
    "plugin_noise_fields": [
        "id",
        "created_at",
        "updated_at",
        "tags",
        "consumer",   # references, not config
        "route",
        "service",
    ],
    # If a single commit changes more than this fraction of all tracked services
    # AND at least bulk_min_services services change → flag as a bulk operation
    # (reformat, migration, mass-tag, etc.) and skip for staleness purposes.
    "bulk_threshold": 0.60,
    "bulk_min_services": 5,

    # When a service changes in a bulk commit, record the event but don't update
    # contentLastCommit.  Set to False to count bulk commits normally.
    "skip_bulk_for_staleness": True,

    # File glob patterns to consider as Kong YAML files.
    "yaml_patterns": ["**/*.yaml", "**/*.yml"],

    # Path fragments to ignore (relative to repo root).
    "exclude_paths": [".github", "node_modules", ".git", "test", "tests", "__pycache__"],

    # Staleness bucket thresholds in days.
    "thresholds": {"fresh": 60, "aging": 180, "stale": 365},

    # How to handle parse errors in historical commits.
    # "skip"  → treat the file as absent at that commit (safe but may miss data)
    # "warn"  → log a warning and skip
    "on_parse_error": "warn",
}


# ── Data structures ────────────────────────────────────────────────────────────

@dataclass
class CommitMeta:
    sha: str
    date: datetime
    author: str
    subject: str


@dataclass
class ServiceChange:
    commit: CommitMeta
    change_type: str          # created | modified | moved | deleted | bulk_skipped
    old_file: Optional[str]
    new_file: Optional[str]
    old_hash: Optional[str]
    new_hash: Optional[str]
    fields_changed: List[str]  # which top-level fields actually differed


@dataclass
class ServiceRecord:
    name: str
    current_file: Optional[str]
    current_hash: Optional[str]
    content_last_commit: Optional[CommitMeta]   # last meaningful change
    file_last_commit: Optional[CommitMeta]       # naive file-level date
    author: Optional[str]
    routes: List[Dict]
    plugins: List[Dict]
    host: Optional[str]
    protocol: Optional[str]
    port: Optional[int]
    path: Optional[str]
    file_history: List[str]                      # all files this service lived in
    changes: List[ServiceChange]                 # full audit trail
    bulk_commits_skipped: int                    # how many bulk commits were excluded
    is_deleted: bool                             # disappeared from repo


# ── Git utilities ──────────────────────────────────────────────────────────────

class GitRepo:
    def __init__(self, root: Path):
        self.root = root
        self._verify()

    def _verify(self):
        result = self._run(["git", "rev-parse", "--is-inside-work-tree"], check=False)
        if result.returncode != 0:
            sys.exit(f"Not a git repository: {self.root}")

    def _run(self, cmd: List[str], check: bool = True, input: Optional[str] = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            cmd, cwd=self.root, capture_output=True, text=True,
            check=check, input=input, encoding="utf-8", errors="replace",
        )

    def commits_touching_yaml(self, patterns: List[str]) -> List[CommitMeta]:
        """
        Returns all commits that touched any YAML file, oldest first.
        Uses --diff-filter=ACMR to include Add/Copy/Modify/Rename only.
        """
        args = [
            "git", "log",
            "--format=%H\x00%aI\x00%ae\x00%s",
            "--diff-filter=ACMR",
            "--reverse",
            "--",
        ] + patterns

        result = self._run(args)
        commits = []
        seen = set()
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split("\x00", 3)
            if len(parts) < 4:
                continue
            sha, date_str, author, subject = parts
            if sha in seen:
                continue
            seen.add(sha)
            try:
                date = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
            except ValueError:
                log.warning(f"Could not parse date for commit {sha}: {date_str}")
                continue
            commits.append(CommitMeta(sha=sha, date=date, author=author, subject=subject))

        log.info(f"Found {len(commits)} commits touching YAML files")
        return commits

    def yaml_files_at_commit(self, sha: str, patterns: List[str], exclude_paths: List[str]) -> List[str]:
        """Returns list of YAML file paths present at a given commit."""
        result = self._run(["git", "ls-tree", "-r", "--name-only", sha], check=False)
        if result.returncode != 0:
            return []
        files = []
        for f in result.stdout.splitlines():
            f = f.strip()
            if not any(f.endswith(p) for p in [".yaml", ".yml"]):
                continue
            if any(excl in f for excl in exclude_paths):
                continue
            files.append(f)
        return files

    def file_content_at_commit(self, sha: str, filepath: str) -> Optional[str]:
        """Returns file content at a commit, or None if the file didn't exist."""
        result = self._run(["git", "show", f"{sha}:{filepath}"], check=False)
        if result.returncode != 0:
            return None
        return result.stdout

    def file_last_commit_date(self, filepath: str) -> Optional[CommitMeta]:
        """Naive file-level last commit — used for comparison only."""
        result = self._run([
            "git", "log", "-1", "--format=%H\x00%aI\x00%ae\x00%s", "--", filepath
        ], check=False)
        if result.returncode != 0 or not result.stdout.strip():
            return None
        parts = result.stdout.strip().split("\x00", 3)
        if len(parts) < 4:
            return None
        sha, date_str, author, subject = parts
        try:
            date = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        except ValueError:
            return None
        return CommitMeta(sha=sha, date=date, author=author, subject=subject)


# ── Kong YAML schema normalisation ────────────────────────────────────────────

class KongNormaliser:
    """
    Handles Kong declarative config across deck v1, v2, v3 and older formats.

    Key schema differences handled:
    - Routes nested under services (v1/v2) vs top-level with service_name (old)
    - Plugin structure changes across deck versions
    - upstream_url vs host/port/protocol split
    - services vs apis (very old format — pre-0.15)
    """

    def __init__(self, cfg: Dict):
        self.service_noise = set(cfg.get("service_noise_fields", []))
        self.route_noise = set(cfg.get("route_noise_fields", []))
        self.plugin_noise = set(cfg.get("plugin_noise_fields", []))

    def extract_services(self, raw: Dict) -> List[Dict]:
        """
        Extract a list of canonical service objects from a parsed YAML document.
        Returns [] if the file doesn't look like a Kong config.
        """
        if not isinstance(raw, dict):
            return []

        services: List[Dict] = []

        # Standard deck format: services key
        if "services" in raw:
            for svc in raw.get("services") or []:
                if isinstance(svc, dict) and "name" in svc:
                    services.append(self._normalise_service(svc, raw))

        # Very old format: apis key (Kong < 0.15)
        elif "apis" in raw:
            for api in raw.get("apis") or []:
                if isinstance(api, dict) and "name" in api:
                    services.append(self._api_to_service(api))

        # Some files only contain routes or plugins (global plugin files, etc.)
        # We treat these as a synthetic service keyed on the file
        # — but only if there's something meaningful to track
        elif "routes" in raw or "plugins" in raw:
            services.append(self._globals_to_service(raw))

        return services

    def _normalise_service(self, svc: Dict, root: Dict) -> Dict:
        """
        Produce a canonical service dict, stripping noise fields and
        normalising structural differences.
        """
        out: Dict[str, Any] = {}

        for k, v in svc.items():
            if k in self.service_noise:
                continue
            if k == "url":
                # url: "http://host:port/path" → split into components
                parsed = self._parse_url(v)
                out.update(parsed)
                continue
            if k == "routes":
                out["routes"] = sorted(
                    [self._normalise_route(r) for r in (v or []) if isinstance(r, dict)],
                    key=lambda r: json.dumps(r, sort_keys=True),
                )
                continue
            if k == "plugins":
                out["plugins"] = sorted(
                    [self._normalise_plugin(p) for p in (v or []) if isinstance(p, dict)],
                    key=lambda p: json.dumps(p, sort_keys=True),
                )
                continue
            out[k] = v

        # Merge top-level routes that reference this service by name
        svc_name = svc.get("name")
        if svc_name and "routes" in root:
            global_routes = [
                r for r in (root.get("routes") or [])
                if isinstance(r, dict) and
                r.get("service", {}).get("name") == svc_name
            ]
            existing = out.get("routes") or []
            merged = existing + [self._normalise_route(r) for r in global_routes]
            out["routes"] = sorted(merged, key=lambda r: json.dumps(r, sort_keys=True))

        # Merge top-level plugins that reference this service by name
        if svc_name and "plugins" in root:
            global_plugins = [
                p for p in (root.get("plugins") or [])
                if isinstance(p, dict) and
                p.get("service", {}).get("name") == svc_name
            ]
            existing = out.get("plugins") or []
            merged = existing + [self._normalise_plugin(p) for p in global_plugins]
            out["plugins"] = sorted(merged, key=lambda p: json.dumps(p, sort_keys=True))

        return out

    def _normalise_route(self, route: Dict) -> Dict:
        out = {}
        for k, v in route.items():
            if k in self.route_noise:
                continue
            if isinstance(v, list):
                out[k] = sorted(v)
            else:
                out[k] = v
        return dict(sorted(out.items()))

    def _normalise_plugin(self, plugin: Dict) -> Dict:
        out = {}
        for k, v in plugin.items():
            if k in self.plugin_noise:
                continue
            if k == "config" and isinstance(v, dict):
                # Recursively sort config keys for determinism
                out[k] = self._deep_sort(v)
            else:
                out[k] = v
        return dict(sorted(out.items()))

    def _api_to_service(self, api: Dict) -> Dict:
        """Convert old-style Kong API object to service-like canonical form."""
        out: Dict[str, Any] = {
            "name": api.get("name"),
            "routes": [],
            "plugins": [],
        }
        if "upstream_url" in api:
            out.update(self._parse_url(api["upstream_url"]))
        route: Dict[str, Any] = {}
        for field in ["uris", "methods", "hosts", "strip_uri", "preserve_host"]:
            if field in api:
                key = field.replace("uris", "paths").replace("strip_uri", "strip_path")
                val = api[field]
                route[key] = sorted(val) if isinstance(val, list) else val
        if route:
            out["routes"] = [dict(sorted(route.items()))]
        return out

    def _globals_to_service(self, raw: Dict) -> Dict:
        """
        Handle files that contain only top-level routes/plugins (global config files).
        Returns a synthetic service entry.
        """
        out: Dict[str, Any] = {"name": "__global__", "routes": [], "plugins": []}
        if "routes" in raw:
            out["routes"] = sorted(
                [self._normalise_route(r) for r in raw["routes"] if isinstance(r, dict)],
                key=lambda r: json.dumps(r, sort_keys=True),
            )
        if "plugins" in raw:
            out["plugins"] = sorted(
                [self._normalise_plugin(p) for p in raw["plugins"] if isinstance(p, dict)],
                key=lambda p: json.dumps(p, sort_keys=True),
            )
        return out

    def _parse_url(self, url: str) -> Dict:
        """Split url string into protocol/host/port/path components."""
        import urllib.parse
        try:
            parsed = urllib.parse.urlparse(url)
            out: Dict[str, Any] = {}
            if parsed.scheme:
                out["protocol"] = parsed.scheme
            if parsed.hostname:
                out["host"] = parsed.hostname
            if parsed.port:
                out["port"] = parsed.port
            if parsed.path and parsed.path != "/":
                out["path"] = parsed.path
            return out
        except Exception:
            return {"host": url}

    def _deep_sort(self, obj: Any) -> Any:
        """Recursively sort dict keys for deterministic hashing."""
        if isinstance(obj, dict):
            return {k: self._deep_sort(v) for k, v in sorted(obj.items())}
        if isinstance(obj, list):
            # Don't sort lists whose order is semantically meaningful
            return [self._deep_sort(i) for i in obj]
        return obj


# ── Hashing ────────────────────────────────────────────────────────────────────

def hash_service(normalised: Dict) -> str:
    """SHA-256 of deterministically serialised service dict. Returns 12-char prefix."""
    blob = json.dumps(normalised, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()[:12]


def diff_service_fields(old: Dict, new: Dict) -> List[str]:
    """Return list of top-level field names that changed between two service dicts."""
    changed = []
    all_keys = set(old) | set(new)
    for k in sorted(all_keys):
        if old.get(k) != new.get(k):
            changed.append(k)
    return changed


# ── Core analyser ─────────────────────────────────────────────────────────────

class KongStalenessAnalyser:

    def __init__(self, repo_path: Path, cfg: Dict):
        self.repo = GitRepo(repo_path)
        self.cfg = cfg
        self.normaliser = KongNormaliser(cfg)

        # State built during scan
        # Keyed by service name (global identity, not file-scoped)
        self.records: Dict[str, ServiceRecord] = {}

        # What we knew at the previous commit: {service_name → (file, hash, normalised)}
        self._prev_state: Dict[str, Tuple[str, str, Dict]] = {}

    # ── Main entry point ──────────────────────────────────────────────────────

    def run(self) -> Dict:
        commits = self.repo.commits_touching_yaml(
            self.cfg.get("yaml_patterns", ["**/*.yaml", "**/*.yml"])
        )
        if not commits:
            log.warning("No commits found touching YAML files")
            return {"services": [], "meta": {}}

        log.info(f"Scanning {len(commits)} commits…")

        snapshots: List[Tuple[CommitMeta, Dict[str, Tuple[str, str, Dict]]]] = []

        for i, commit in enumerate(commits):
            if i % 50 == 0:
                log.info(f"  commit {i+1}/{len(commits)} — {commit.sha[:8]} {commit.date.date()}")
            snapshot = self._snapshot_at_commit(commit)
            snapshots.append((commit, snapshot))

        log.info("Computing diffs between adjacent commits…")
        self._compute_diffs(snapshots)

        log.info("Detecting bulk / reformat commits…")
        bulk_shas = self._detect_bulk_commits(snapshots)
        log.info(f"  {len(bulk_shas)} bulk commits identified")

        log.info("Applying bulk commit exclusions…")
        self._apply_bulk_exclusions(bulk_shas)

        log.info("Enriching records with naive file-level dates…")
        self._enrich_file_dates()

        return self._build_output(bulk_shas, len(commits))

    # ── Snapshot ──────────────────────────────────────────────────────────────

    def _snapshot_at_commit(
        self, commit: CommitMeta
    ) -> Dict[str, Tuple[str, str, Dict]]:
        """
        Returns {service_name → (filepath, hash, normalised_dict)} for all
        services visible at this commit.
        """
        exclude = self.cfg.get("exclude_paths", [])
        patterns = self.cfg.get("yaml_patterns", ["**/*.yaml", "**/*.yml"])
        files = self.repo.yaml_files_at_commit(commit.sha, patterns, exclude)

        state: Dict[str, Tuple[str, str, Dict]] = {}

        for filepath in files:
            content = self.repo.file_content_at_commit(commit.sha, filepath)
            if content is None:
                continue
            services = self._parse_file(content, filepath, commit)
            for svc in services:
                name = svc.get("name")
                if not name:
                    continue
                h = hash_service(svc)
                # Later files win on duplicate names — last write wins
                state[name] = (filepath, h, svc)

        return state

    def _parse_file(self, content: str, filepath: str, commit: CommitMeta) -> List[Dict]:
        """Parse YAML content and extract normalised service objects."""
        on_error = self.cfg.get("on_parse_error", "warn")
        try:
            docs = list(yaml.safe_load_all(content))
        except yaml.YAMLError as e:
            if on_error == "warn":
                log.warning(f"YAML parse error at {commit.sha[:8]}:{filepath}: {e}")
            return []

        services = []
        for doc in docs:
            if doc is None:
                continue
            services.extend(self.normaliser.extract_services(doc))
        return services

    # ── Diff computation ──────────────────────────────────────────────────────

    def _compute_diffs(
        self,
        snapshots: List[Tuple[CommitMeta, Dict[str, Tuple[str, str, Dict]]]],
    ):
        """
        Walk adjacent commit pairs (oldest→newest) and register changes.
        This is the full diff scan — correct for reverts, unlike stop-early.
        """
        prev_state: Dict[str, Tuple[str, str, Dict]] = {}

        for commit, curr_state in snapshots:
            all_names = set(prev_state) | set(curr_state)

            for name in all_names:
                prev = prev_state.get(name)
                curr = curr_state.get(name)

                if prev is None and curr is not None:
                    # Service appeared — created or moved from a renamed/deleted file
                    self._register_created(name, curr, commit)

                elif prev is not None and curr is None:
                    # Service disappeared — deleted or file removed
                    self._register_deleted(name, prev, commit)

                elif prev is not None and curr is not None:
                    prev_file, prev_hash, prev_norm = prev
                    curr_file, curr_hash, curr_norm = curr

                    if curr_file != prev_file and curr_hash == prev_hash:
                        # File moved, content identical → structural move only
                        self._register_moved(name, prev_file, curr_file, curr_hash, commit)

                    elif curr_hash != prev_hash:
                        # Content changed
                        changed_fields = diff_service_fields(prev_norm, curr_norm)
                        self._register_modified(
                            name, curr_file, prev_hash, curr_hash, curr_norm,
                            changed_fields, commit
                        )
                        # If it also moved file in same commit, note that
                        if curr_file != prev_file:
                            self.records[name].file_history.append(curr_file)

            prev_state = curr_state

        # Mark surviving services and populate final state
        final_state = snapshots[-1][1] if snapshots else {}
        for name, record in self.records.items():
            if name not in final_state:
                record.is_deleted = True
            else:
                filepath, h, norm = final_state[name]
                record.current_file = filepath
                record.current_hash = h
                # Populate display fields from final normalised form
                record.routes = norm.get("routes") or []
                record.plugins = norm.get("plugins") or []
                record.host = norm.get("host")
                record.protocol = norm.get("protocol")
                record.port = norm.get("port")
                record.path = norm.get("path")

    def _register_created(
        self, name: str, curr: Tuple[str, str, Dict], commit: CommitMeta
    ):
        filepath, h, norm = curr
        if name not in self.records:
            self.records[name] = ServiceRecord(
                name=name,
                current_file=filepath,
                current_hash=h,
                content_last_commit=commit,
                file_last_commit=None,
                author=commit.author,
                routes=norm.get("routes") or [],
                plugins=norm.get("plugins") or [],
                host=norm.get("host"),
                protocol=norm.get("protocol"),
                port=norm.get("port"),
                path=norm.get("path"),
                file_history=[filepath],
                changes=[],
                bulk_commits_skipped=0,
                is_deleted=False,
            )
        rec = self.records[name]
        rec.changes.append(ServiceChange(
            commit=commit,
            change_type="created",
            old_file=None,
            new_file=filepath,
            old_hash=None,
            new_hash=h,
            fields_changed=[],
        ))
        rec.content_last_commit = commit
        rec.author = commit.author

    def _register_deleted(
        self, name: str, prev: Tuple[str, str, Dict], commit: CommitMeta
    ):
        if name not in self.records:
            return
        rec = self.records[name]
        rec.changes.append(ServiceChange(
            commit=commit,
            change_type="deleted",
            old_file=prev[0],
            new_file=None,
            old_hash=prev[1],
            new_hash=None,
            fields_changed=[],
        ))

    def _register_moved(
        self, name: str, old_file: str, new_file: str,
        h: str, commit: CommitMeta
    ):
        if name not in self.records:
            return
        rec = self.records[name]
        if new_file not in rec.file_history:
            rec.file_history.append(new_file)
        rec.changes.append(ServiceChange(
            commit=commit,
            change_type="moved",
            old_file=old_file,
            new_file=new_file,
            old_hash=h,
            new_hash=h,
            fields_changed=[],
        ))
        # A file move is NOT a content change — don't update content_last_commit

    def _register_modified(
        self, name: str, filepath: str,
        old_hash: str, new_hash: str, new_norm: Dict,
        fields_changed: List[str], commit: CommitMeta
    ):
        if name not in self.records:
            # Service existed before our earliest commit — treat as initial state
            self.records[name] = ServiceRecord(
                name=name,
                current_file=filepath,
                current_hash=new_hash,
                content_last_commit=commit,
                file_last_commit=None,
                author=commit.author,
                routes=new_norm.get("routes") or [],
                plugins=new_norm.get("plugins") or [],
                host=new_norm.get("host"),
                protocol=new_norm.get("protocol"),
                port=new_norm.get("port"),
                path=new_norm.get("path"),
                file_history=[filepath],
                changes=[],
                bulk_commits_skipped=0,
                is_deleted=False,
            )
        rec = self.records[name]
        rec.changes.append(ServiceChange(
            commit=commit,
            change_type="modified",
            old_file=filepath,
            new_file=filepath,
            old_hash=old_hash,
            new_hash=new_hash,
            fields_changed=fields_changed,
        ))
        rec.content_last_commit = commit
        rec.author = commit.author
        rec.current_hash = new_hash

    # ── Bulk commit detection ─────────────────────────────────────────────────

    def _detect_bulk_commits(
        self,
        snapshots: List[Tuple[CommitMeta, Dict[str, Tuple[str, str, Dict]]]],
    ) -> Set[str]:
        """
        Identify commits where an implausibly large fraction of services changed.
        These are almost certainly reformats, mass-tag operations, or migrations.

        Heuristics used:
        1. Fraction of all known services changed in a single commit
        2. Subject line keywords (fmt, format, reformat, lint, yaml-fmt, etc.)
        3. All changed services have identical fields_changed lists (mass operation)
        """
        bulk_shas: Set[str] = set()
        threshold = self.cfg.get("bulk_threshold", 0.60)
        min_svc = self.cfg.get("bulk_min_services", 5)

        # Group changes by commit sha
        commit_changes: Dict[str, List[ServiceChange]] = defaultdict(list)
        for rec in self.records.values():
            for chg in rec.changes:
                if chg.change_type == "modified":
                    commit_changes[chg.commit.sha].append(chg)

        total_services = len(self.records)
        if total_services == 0:
            return bulk_shas

        # Build commit metadata index
        commit_meta: Dict[str, CommitMeta] = {}
        for _, snapshot in snapshots:
            pass  # we get commit meta from change objects
        for rec in self.records.values():
            for chg in rec.changes:
                commit_meta[chg.commit.sha] = chg.commit

        for sha, changes in commit_changes.items():
            is_bulk = False
            reasons = []

            # Heuristic 1: fraction of services changed
            fraction = len(changes) / total_services
            if len(changes) >= min_svc and fraction >= threshold:
                is_bulk = True
                reasons.append(
                    f"changed {len(changes)}/{total_services} services "
                    f"({fraction:.0%} ≥ threshold {threshold:.0%})"
                )

            # Heuristic 2: commit subject keywords
            meta = commit_meta.get(sha)
            if meta:
                subject_lower = meta.subject.lower()
                bulk_keywords = [
                    "reformat", "fmt", "format", "lint", "yaml-fmt", "yamlfmt",
                    "prettier", "whitespace", "auto-format", "style:", "chore:",
                    "bump deck", "migrate", "mass update", "bulk update",
                    "rename all", "add tags", "global tags", "add team",
                ]
                if any(kw in subject_lower for kw in bulk_keywords):
                    is_bulk = True
                    reasons.append(f"subject matches bulk keyword: '{meta.subject}'")

            # Heuristic 3: all changes affect the same fields (mass operation pattern)
            if len(changes) >= min_svc:
                field_sets = [frozenset(c.fields_changed) for c in changes if c.fields_changed]
                if field_sets and len(set(field_sets)) == 1:
                    # Every service changed exactly the same fields → mass operation
                    is_bulk = True
                    reasons.append(
                        f"all {len(changes)} services changed identical fields: "
                        f"{sorted(field_sets[0])}"
                    )

            if is_bulk:
                bulk_shas.add(sha)
                log.info(f"  Bulk commit {sha[:8]} ({meta.date.date() if meta else '?'}): {'; '.join(reasons)}")

        return bulk_shas

    def _apply_bulk_exclusions(self, bulk_shas: Set[str]):
        """
        For bulk commits: mark changes as bulk_skipped and rewind
        content_last_commit to the most recent non-bulk change.
        """
        if not self.cfg.get("skip_bulk_for_staleness", True):
            return

        for rec in self.records.values():
            # Rebuild content_last_commit ignoring bulk changes
            meaningful_changes = [
                c for c in rec.changes
                if c.change_type in ("created", "modified", "moved")
                and c.commit.sha not in bulk_shas
            ]
            bulk_changes = [
                c for c in rec.changes
                if c.change_type == "modified" and c.commit.sha in bulk_shas
            ]

            # Relabel bulk changes in the audit trail
            for chg in bulk_changes:
                chg.change_type = "bulk_skipped"
                rec.bulk_commits_skipped += 1

            # Recompute content_last_commit from non-bulk changes
            if meaningful_changes:
                # Sort by date, take most recent
                latest = max(meaningful_changes, key=lambda c: c.commit.date)
                rec.content_last_commit = latest.commit
                rec.author = latest.commit.author
            # If all changes were bulk, content_last_commit stays as-is
            # (best we can do — the service has a history but only bulk changes)

    # ── File-level dates ──────────────────────────────────────────────────────

    def _enrich_file_dates(self):
        """Populate the naive file-last-commit date for comparison display."""
        for rec in self.records.values():
            if rec.current_file:
                meta = self.repo.file_last_commit_date(rec.current_file)
                rec.file_last_commit = meta

    # ── Output ────────────────────────────────────────────────────────────────

    def _build_output(self, bulk_shas: Set[str], total_commits: int) -> Dict:
        now = datetime.now(timezone.utc)
        thresholds = self.cfg.get("thresholds", {"fresh": 60, "aging": 180, "stale": 365})

        def days_since(dt: Optional[datetime]) -> Optional[int]:
            if dt is None:
                return None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0, (now - dt).days)

        def staleness_bucket(days: Optional[int]) -> str:
            if days is None:
                return "unknown"
            if days < thresholds["fresh"]:
                return "fresh"
            if days < thresholds["aging"]:
                return "aging"
            if days < thresholds["stale"]:
                return "stale"
            return "dead"

        services_out = []
        for name, rec in sorted(self.records.items()):
            content_days = days_since(
                rec.content_last_commit.date if rec.content_last_commit else None
            )
            file_days = days_since(
                rec.file_last_commit.date if rec.file_last_commit else None
            )

            # Drift: how misleading is the file-level date?
            drift_days = None
            drift_reason = None
            if content_days is not None and file_days is not None:
                drift_days = content_days - file_days
                if drift_days > 14:
                    # Find the cause from change history
                    bulk_in_file = [
                        c for c in rec.changes if c.change_type == "bulk_skipped"
                    ]
                    moves = [c for c in rec.changes if c.change_type == "moved"]
                    if moves:
                        drift_reason = (
                            f"service moved {len(moves)}× across files; "
                            "file date reflects latest move, not content change"
                        )
                    elif bulk_in_file:
                        drift_reason = (
                            f"file touched by {len(bulk_in_file)} bulk operation(s) "
                            f"(reformat/migration); service content unchanged"
                        )
                    else:
                        # Count co-located changes (other services in same file)
                        drift_reason = (
                            "file modified by changes to other services in the same file; "
                            "this service's content-hash was stable"
                        )

            # Meaningful change timeline (non-bulk)
            meaningful_changes = [
                {
                    "date": c.commit.date.isoformat(),
                    "commit": c.commit.sha[:8],
                    "author": c.commit.author,
                    "type": c.change_type,
                    "fields": c.fields_changed,
                    "from_file": c.old_file,
                    "to_file": c.new_file,
                }
                for c in rec.changes
                if c.change_type not in ("bulk_skipped", "deleted")
            ]

            services_out.append({
                "name": name,
                "currentFile": rec.current_file,
                "isDeleted": rec.is_deleted,

                # Dates
                "contentLastCommit": (
                    rec.content_last_commit.date.isoformat()
                    if rec.content_last_commit else None
                ),
                "contentLastCommitSha": (
                    rec.content_last_commit.sha[:8]
                    if rec.content_last_commit else None
                ),
                "contentLastAuthor": rec.author,
                "fileLastCommit": (
                    rec.file_last_commit.date.isoformat()
                    if rec.file_last_commit else None
                ),

                # Staleness
                "contentAgeDays": content_days,
                "fileAgeDays": file_days,
                "driftDays": drift_days,
                "driftReason": drift_reason,
                "staleness": staleness_bucket(content_days),
                "fileNaiveStaleness": staleness_bucket(file_days),

                # Structure
                "hash": rec.current_hash,
                "host": rec.host,
                "protocol": rec.protocol,
                "port": rec.port,
                "path": rec.path,
                "routes": rec.routes,
                "plugins": rec.plugins,
                "fileHistory": rec.file_history,

                # Audit
                "totalChanges": len(meaningful_changes),
                "bulkCommitsSkipped": rec.bulk_commits_skipped,
                "changes": meaningful_changes[-20:],  # last 20 for UI
            })

        # Repo-level stats
        buckets = defaultdict(int)
        for s in services_out:
            buckets[s["staleness"]] += 1

        return {
            "generatedAt": now.isoformat(),
            "repoPath": str(self.repo.root),
            "totalCommitsScanned": total_commits,
            "bulkCommitsDetected": len(bulk_shas),
            "bulkCommitShas": sorted(bulk_shas),
            "stats": {
                "total": len(services_out),
                "fresh": buckets["fresh"],
                "aging": buckets["aging"],
                "stale": buckets["stale"],
                "dead": buckets["dead"],
                "deleted": sum(1 for s in services_out if s["isDeleted"]),
                "unknown": buckets["unknown"],
            },
            "services": services_out,
        }


# ── CLI ────────────────────────────────────────────────────────────────────────

def load_config(path: Optional[Path]) -> Dict:
    cfg = deepcopy(DEFAULT_CONFIG)
    if path and path.exists():
        with open(path) as f:
            overrides = json.load(f)
        cfg.update(overrides)
        log.info(f"Loaded config from {path}")
    return cfg


def main():
    parser = argparse.ArgumentParser(
        description="Intelligent per-service staleness analyser for Kong declarative YAML repos",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("repo", type=Path, help="Path to the Kong YAML git repository")
    parser.add_argument("-o", "--output", type=Path, default=None,
                        help="Output JSON path (default: stdout)")
    parser.add_argument("-c", "--config", type=Path, default=None,
                        help="JSON config file to override defaults")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show detailed progress")
    parser.add_argument("--include-deleted", action="store_true",
                        help="Include deleted services in output")
    parser.add_argument("--no-bulk-detection", action="store_true",
                        help="Disable bulk/reformat commit detection")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        datefmt="%H:%M:%S",
    )

    if not args.repo.exists():
        sys.exit(f"Repository path does not exist: {args.repo}")

    cfg = load_config(args.config)
    if args.no_bulk_detection:
        cfg["skip_bulk_for_staleness"] = False
        cfg["bulk_threshold"] = 1.1  # effectively disable

    analyser = KongStalenessAnalyser(args.repo, cfg)
    result = analyser.run()

    if not args.include_deleted:
        result["services"] = [s for s in result["services"] if not s["isDeleted"]]

    output = json.dumps(result, indent=2, ensure_ascii=False, default=str)

    if args.output:
        args.output.write_text(output, encoding="utf-8")
        log.info(f"Report written to {args.output}")
        # Print summary to stderr
        stats = result["stats"]
        print(
            f"\nDone — {stats['total']} services across "
            f"{result['totalCommitsScanned']} commits\n"
            f"  ✓ Fresh   {stats['fresh']}\n"
            f"  ~ Aging   {stats['aging']}\n"
            f"  ↓ Stale   {stats['stale']}\n"
            f"  ⚠ Dead    {stats['dead']}\n"
            f"  ⬡ Bulk commits excluded: {result['bulkCommitsDetected']}",
            file=sys.stderr,
        )
    else:
        print(output)


if __name__ == "__main__":
    main()
