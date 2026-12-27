#!/usr/bin/env python3
"""Whitelist-only exporter for SnapRelay public release candidate trees.

Guarantees:
1. Only explicitly allowlisted repository-relative files are copied.
2. Hard deny-list rejects audit drafts, secrets, keys, APKs, apps, .build, .git, and raw screenshots.
3. Rejects path traversal (..), absolute paths, and any symlink in source or destination.
4. Scans exported text files for common secret/PII/private-topology leaks.
5. Verifies every relative Markdown link in exported .md files resolves inside the exported tree.
6. Emits an anonymous JSON manifest with per-file SHA-256 digests.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Iterable

ALLOWLIST_FILES: list[str] = [
    ".gitattributes",
    ".gitignore",
    "LICENSE",
    "PRIVACY.md",
    "README.md",
    "RELEASE_NOTES.md",
    "SECURITY.md",
    "THIRD_PARTY_NOTICES.md",
    "benchmark.csv",
    "latency.csv",
    "lan.sh",
    "start.sh",
    "pair.sh",
    ".github/workflows/ci.yml",
    ".github/workflows/release.yml",
    "assets/icon/SnapRelay.png",
    "assets/icon/android-preview.png",
    "assets/icon/export.sh",
    "docs/ANDROID_SIGNING_MIGRATION.md",
    "docs/MAC_KEY_MIGRATION.md",
    "docs/PROTOCOL.md",
    "docs/SUPPLY_CHAIN.md",
    "docs/screenshots/mac-panel.png",
    "docs/screenshots/android-home.png",
    "docs/screenshots/android-devices.png",
    "relay/Caddyfile.example",
    "relay/Dockerfile",
    "relay/README.md",
    "relay/deploy.sh",
    "relay/go.mod",
    "relay/go.sum",
    "relay/main.go",
    "relay/main_test.go",
    "relay/ws.go",
    "relay/ws_test.go",
    "relay/snaprelay-relay.service",
    "mac/Application.swift",
    "mac/Bluetooth.swift",
    "mac/DeliveryState.swift",
    "mac/Info.plist",
    "mac/Panel.swift",
    "mac/RelayClient.swift",
    "mac/Runtime.swift",
    "mac/SnapRelay.icns",
    "mac/SnapRelay.swift",
    "mac/build.sh",
    "mac/install.sh",
    "mac/tests/PairingLoopback.swift",
    "mac/tests/pairing.py",
    "mac/tests/relay_e2e.py",
    "mac/tests/security_suite.py",
    "mac/tests/ws_e2e.py",
    "android/.gitignore",
    "android/gradlew",
    "android/gradlew.bat",
    "android/gradle.properties",
    "android/settings.gradle",
    "android/gradle/verification-metadata.xml",
    "android/gradle/wrapper/gradle-wrapper.jar",
    "android/gradle/wrapper/gradle-wrapper.properties",
    "android/app/build.gradle",
    "android/app/gradle.lockfile",
    "android/app/proguard-rules.pro",
    "android/app/src/main/AndroidManifest.xml",
    "android/app/src/main/assets/MaterialSymbols-LICENSE.txt",
    "android/app/src/main/res/xml/network_security_config.xml",
    "android/app/src/debug/res/xml/network_security_config.xml",
    "android/app/src/main/res/drawable-nodpi/snaprelay_art.png",
    "android/app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml",
    "android/app/src/main/res/mipmap-anydpi-v33/ic_launcher.xml",
    "android/app/src/main/res/values/ids.xml",
    "results/0.4.0/README.md",
    "results/0.5.0/README.md",
    "results/0.7.0/README.md",
    "results/early-run.csv",
    "results/mac-app.md",
    "scripts/export-public.py",
    "scripts/build-release.sh",
    "scripts/verify-gradle-wrapper.sh",
    "tests/bench.py",
    "tests/bench_ws_hybrid.py",
    "tests/desktop.py",
    "tests/probe/SnapProbe.java",
    "tests/probe/build.sh",
    "tests/probe/latency.py",
    "tests/probe/run.sh",
    "tests/read.swift",
    "tests/report.py",
    "tests/terminal.py",
]

ALLOWLIST_GLOBS: list[str] = [
    "android/app/src/main/java/dev/snaprelay/*.kt",
    "android/app/src/test/java/dev/snaprelay/*.kt",
    "android/app/src/androidTest/java/dev/snaprelay/*.kt",
    "android/app/src/main/res/drawable/*.xml",
]

DENY_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^SECURITY_AUDIT", re.I),
    re.compile(r"^\.(build|git|snaprelay)/"),
    re.compile(r"(^|/)\.env(\.|$)"),
    re.compile(r"(^|/)relay\.env$"),
    re.compile(r"(^|/)local\.properties$"),
    re.compile(r"(^|/)(signing|release-signing|keystore)\.properties$"),
    re.compile(r"\.(apk|aab|p12|pfx|pem|key|crt|der|jks|keystore|local|backup)$", re.I),
    re.compile(r"\.app(/|$)"),
    re.compile(r"^results/[^/]+/[^/]+\.png$", re.I),
    re.compile(r"^RELEASE_PLAN\.md$"),
    re.compile(r"^IMPLEMENTATION_LOG\.md$"),
    re.compile(r"^docs/ONSITE_CHECKLIST_F\.md$"),
]

TEXT_EXTENSIONS = {
    ".md", ".txt", ".csv", ".log", ".json", ".yaml", ".yml", ".toml", ".xml", ".plist",
    ".sh", ".bat", ".py", ".go", ".mod", ".sum", ".swift", ".kt", ".java", ".gradle", ".pro",
    ".properties", ".service", ".example", "",
}

LEAK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("hardware_address", re.compile(r"(?i)(?<![0-9a-f:])(?!02:00:00:00:00:01)(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f:])")),
    ("home_path", re.compile(r"/Users/[a-zA-Z0-9_.-]+/")),
    ("cloud_identifier", re.compile(r"\bocid1\.[a-z]+\.")),
    ("network_name", re.compile(r'(?i)\bssid\s*[:=]\s*[a-z0-9][\w.-]+')),
    ("audit_file_ref", re.compile(r"SECURITY[_]AUDIT_FINDINGS|SECURITY[_]AUDIT\.md")),
    ("hardcoded_hex_token_64", re.compile(r'(?i)(token|secret|auth)\s*[:=]\s*["\'][0-9a-f]{64}["\']')),
]

# Files where documentation explains exclusions or tests check patterns.
LEAK_SCAN_SKIP = {
    ".gitignore",
}

MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_safe_relpath(rel: str) -> bool:
    if not rel or rel.startswith("/") or "\\" in rel:
        return False
    parts = rel.split("/")
    return all(p not in ("", ".", "..") for p in parts)


def is_denied(rel: str) -> bool:
    return any(p.search(rel) for p in DENY_PATTERNS)


def has_symlink_component(root: Path, rel: str) -> bool:
    cur = root
    if cur.is_symlink():
        return True
    for part in rel.split("/"):
        cur = cur / part
        if cur.is_symlink():
            return True
    return False


def collect_allowlist(repo: Path) -> tuple[list[str], list[str]]:
    selected: set[str] = set()
    missing: list[str] = []
    for rel in ALLOWLIST_FILES:
        if not is_safe_relpath(rel):
            raise SystemExit(f"Unsafe path in allowlist: {rel}")
        if is_denied(rel):
            raise SystemExit(f"Denied path appeared in allowlist: {rel}")
        target = repo / rel
        if has_symlink_component(repo, rel):
            raise SystemExit(f"Refusing symlink in source: {rel}")
        if target.is_file():
            selected.add(rel)
        else:
            missing.append(rel)
    for pattern in ALLOWLIST_GLOBS:
        if not is_safe_relpath(pattern):
            raise SystemExit(f"Unsafe glob in allowlist: {pattern}")
        parent_rel = pattern.rsplit("/", 1)[0]
        if has_symlink_component(repo, parent_rel):
            raise SystemExit(f"Refusing symlink directory in source: {parent_rel}")
        for match in sorted(repo.glob(pattern)):
            rel = match.relative_to(repo).as_posix()
            if not is_safe_relpath(rel):
                raise SystemExit(f"Unsafe matched path: {rel}")
            if is_denied(rel):
                raise SystemExit(f"Denied path matched glob: {rel}")
            if has_symlink_component(repo, rel):
                raise SystemExit(f"Refusing symlink in source: {rel}")
            if match.is_file():
                selected.add(rel)
    return sorted(selected), missing


def scan_leaks(root: Path, rels: Iterable[str]) -> list[str]:
    findings: list[str] = []
    for rel in rels:
        if rel in LEAK_SCAN_SKIP:
            continue
        path = root / rel
        if path.suffix.lower() not in TEXT_EXTENSIONS:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(content.splitlines(), start=1):
            if rel.endswith((".csv", ".log")):
                if re.search(r"\b(?:(?:10|127)\.\d+|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.\d+\.\d+\b|\b\d{13}\b|\b[\da-fA-F]{8}-(?:[\da-fA-F]{4}-){3}[\da-fA-F]{12}\b", line):
                    findings.append(f"{rel}:{lineno}: unsanitized measurement")
            for name, pat in LEAK_PATTERNS:
                if pat.search(line):
                    findings.append(f"{rel}:{lineno}: matched {name}")
    return findings


def check_markdown_links(root: Path, rels: Iterable[str]) -> list[str]:
    broken: list[str] = []
    root_resolved = root.resolve()
    for rel in rels:
        if not rel.endswith(".md"):
            continue
        md_path = root / rel
        content = md_path.read_text(encoding="utf-8")
        # Strip fenced code blocks to avoid false positives on syntax examples.
        stripped = re.sub(r"```.*?```", "", content, flags=re.S)
        for m in MD_LINK_RE.finditer(stripped):
            raw_target = m.group(1).strip()
            if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_no_anchor = raw_target.split("#", 1)[0].split("?", 1)[0]
            if not target_no_anchor:
                continue
            resolved = (md_path.parent / target_no_anchor).resolve()
            try:
                resolved.relative_to(root_resolved)
            except ValueError:
                broken.append(f"{rel}: link escapes export root -> {raw_target}")
                continue
            if not resolved.exists():
                broken.append(f"{rel}: missing link target -> {raw_target}")
    return broken


def main() -> int:
    parser = argparse.ArgumentParser(description="Export allowlisted SnapRelay public tree.")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    parser.add_argument("--out", required=False, help="Target directory for exported snapshot")
    parser.add_argument("--manifest", help="Optional path to write JSON manifest")
    parser.add_argument("--allow-missing", action="store_true", help="Warn instead of failing on missing optional allowlist items")
    parser.add_argument("--scan-only", action="store_true", help="Run leak & link checks without copying")
    args = parser.parse_args()

    repo = Path(args.repo).resolve()
    if not repo.is_dir():
        print(f"ERROR: repo directory not found: {repo}", file=sys.stderr)
        return 1

    rels, missing = collect_allowlist(repo)
    if missing:
        msg = f"Missing allowlisted files ({len(missing)}): " + ", ".join(missing)
        if args.allow_missing:
            print("WARN:", msg, file=sys.stderr)
        else:
            print("ERROR:", msg, file=sys.stderr)
            return 1

    leaks = scan_leaks(repo, rels)
    if leaks:
        print("ERROR: potential sensitive/identifiable content detected:", file=sys.stderr)
        for item in leaks:
            print("  -", item, file=sys.stderr)
        return 1

    if args.scan_only:
        links = check_markdown_links(repo, rels)
        if links:
            print("ERROR: broken markdown links:", file=sys.stderr)
            for item in links:
                print("  -", item, file=sys.stderr)
            return 1
        print(f"SCAN_OK files={len(rels)} leaks=0 broken_links=0")
        return 0

    if not args.out:
        parser.error("--out is required unless --scan-only is set")
    out = Path(args.out)
    if out.is_symlink():
        print(f"ERROR: refusing symlink destination: {out}", file=sys.stderr)
        return 1
    out_resolved = out.resolve()
    if out_resolved == repo:
        print("ERROR: output directory must differ from repo root", file=sys.stderr)
        return 1
    if out.exists():
        if any(out.iterdir()):
            print(f"ERROR: output directory must be empty: {out}", file=sys.stderr)
            return 1
    else:
        out.mkdir(parents=True, mode=0o755)

    entries = []
    for rel in rels:
        src = repo / rel
        dst = out_resolved / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst, follow_symlinks=False)
        entries.append({"path": rel, "bytes": dst.stat().st_size, "sha256": sha256_file(dst)})

    # Re-verify exported tree itself (symlinks, leaks, links).
    exported_links = check_markdown_links(out_resolved, rels)
    if exported_links:
        print("ERROR: broken markdown links in exported tree:", file=sys.stderr)
        for item in exported_links:
            print("  -", item, file=sys.stderr)
        return 1

    exported_leaks = scan_leaks(out_resolved, rels)
    if exported_leaks:
        print("ERROR: leak detected in exported tree:", file=sys.stderr)
        for item in exported_leaks:
            print("  -", item, file=sys.stderr)
        return 1

    manifest = {
        "schema": "snaprelay-public-export-v1",
        "file_count": len(entries),
        "missing_allowlist": missing,
        "leaks": 0,
        "broken_links": 0,
        "files": entries,
    }
    if args.manifest:
        mpath = Path(args.manifest)
        mpath.parent.mkdir(parents=True, exist_ok=True)
        mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    print(f"EXPORT_OK files={len(entries)} out={out_resolved}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
