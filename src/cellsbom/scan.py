"""Scan a source tree of open-source cellular software and emit a CycloneDX 1.5 SBOM.

Deterministic and rule-based: it reads build manifests that 5G core and RAN
projects commonly use (Meson wraps and dependency() calls, Debian control
files, Dockerfiles, git submodules) and records each component with a
Package URL (purl). No network access and no machine learning are involved.
"""
from __future__ import annotations

import argparse
import configparser
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

LICENSE_MARKERS = [
    ("AGPL-3.0", "GNU AFFERO GENERAL PUBLIC LICENSE"),
    ("GPL-3.0", "GNU GENERAL PUBLIC LICENSE\n                       Version 3"),
    ("GPL-2.0", "GNU GENERAL PUBLIC LICENSE\n                       Version 2"),
    ("LGPL-2.1", "GNU LESSER GENERAL PUBLIC LICENSE"),
    ("Apache-2.0", "Apache License"),
    ("MIT", "Permission is hereby granted, free of charge"),
    ("BSD-3-Clause", "Redistribution and use in source and binary forms"),
]

SKIP_DIRS = {".git", "node_modules", "build", "__pycache__"}


def detect_license(root: Path) -> str | None:
    for name in ("LICENSE", "LICENSE.txt", "COPYING", "LICENSE.md"):
        f = root / name
        if f.is_file():
            text = f.read_text(errors="ignore")[:4000]
            norm = re.sub(r"\s+", " ", text)
            for spdx, marker in LICENSE_MARKERS:
                if re.sub(r"\s+", " ", marker) in norm:
                    return spdx
    return None


def walk(root: Path, pattern: str):
    for p in root.rglob(pattern):
        if not any(part in SKIP_DIRS for part in p.relative_to(root).parts):
            yield p


def github_purl(url: str, version: str | None) -> str:
    m = re.search(r"github\.com[/:]([^/]+)/([^/.]+)", url)
    if m:
        purl = f"pkg:github/{m.group(1).lower()}/{m.group(2).lower()}"
    else:
        purl = "pkg:generic/" + re.sub(r"[^A-Za-z0-9._-]", "-", url.rstrip("/").split("/")[-1].removesuffix(".git"))
    return purl + (f"@{version}" if version else "")


def scan_meson_wraps(root: Path):
    for wrap in walk(root, "*.wrap"):
        cp = configparser.ConfigParser()
        try:
            cp.read(wrap)
        except configparser.Error:
            continue
        for section in cp.sections():
            s = cp[section]
            url = s.get("url") or s.get("source_url")
            if not url:
                continue
            version = s.get("revision") or s.get("source_hash")
            yield {
                "name": wrap.stem,
                "version": s.get("revision") or "",
                "purl": github_purl(url, version if s.get("revision") else None),
                "evidence": f"meson wrap ({section})",
                "file": str(wrap.relative_to(root)),
            }


DEP_RE = re.compile(r"""(?<![\w.])dependency\(\s*['"]([^'"]+)['"](?:[^)]*?version\s*:\s*['"]([^'"]+)['"])?""", re.S)


def scan_meson_dependencies(root: Path):
    for mb in walk(root, "meson.build"):
        for m in DEP_RE.finditer(mb.read_text(errors="ignore")):
            yield {
                "name": m.group(1),
                "version": m.group(2) or "",
                "purl": f"pkg:generic/{m.group(1)}",
                "evidence": "meson dependency() via pkg-config",
                "file": str(mb.relative_to(root)),
            }


def scan_debian_control(root: Path):
    for ctrl in walk(root, "control"):
        if ctrl.parent.name != "debian":
            continue
        text = ctrl.read_text(errors="ignore")
        m = re.search(r"^Build-Depends:(.*?)(?=^\S)", text, re.S | re.M)
        if not m:
            continue
        for item in m.group(1).split(","):
            first = item.split("|")[0].strip()
            if not first:
                continue
            pm = re.match(r"([A-Za-z0-9.+-]+)\s*(?:\(([^)]*)\))?", first)
            if pm:
                yield {
                    "name": pm.group(1),
                    "version": (pm.group(2) or "").strip(),
                    "purl": f"pkg:deb/debian/{pm.group(1)}",
                    "evidence": "debian Build-Depends",
                    "file": str(ctrl.relative_to(root)),
                }


def scan_dockerfiles(root: Path):
    for df in list(walk(root, "Dockerfile")) + list(walk(root, "Dockerfile.*")):
        for line in df.read_text(errors="ignore").splitlines():
            m = re.match(r"\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)", line, re.I)
            if m and not m.group(1).startswith("$"):
                image = m.group(1)
                name, _, tag = image.partition(":")
                yield {
                    "name": name,
                    "version": tag,
                    "purl": f"pkg:docker/{name}" + (f"@{tag}" if tag else ""),
                    "evidence": "Dockerfile base image",
                    "file": str(df.relative_to(root)),
                }


def scan_submodules(root: Path):
    gm = root / ".gitmodules"
    if gm.is_file():
        for m in re.finditer(r"path\s*=\s*(\S+)\s+url\s*=\s*(\S+)", gm.read_text(errors="ignore")):
            yield {
                "name": m.group(1),
                "version": "",
                "purl": github_purl(m.group(2), None),
                "evidence": "git submodule",
                "file": ".gitmodules",
            }


SCANNERS = [scan_meson_wraps, scan_meson_dependencies, scan_debian_control, scan_dockerfiles, scan_submodules]


def build_sbom(root: Path, project_name: str | None = None) -> dict:
    components: dict[str, dict] = {}
    for scanner in SCANNERS:
        for c in scanner(root):
            key = c["purl"]
            entry = components.setdefault(key, {
                "type": "library",
                "bom-ref": key,
                "name": c["name"],
                "purl": key,
                "properties": [],
            })
            if c["version"] and "version" not in entry:
                entry["version"] = c["version"]
            prop = {"name": "cellsbom:evidence", "value": f'{c["evidence"]}: {c["file"]}'}
            if prop not in entry["properties"]:
                entry["properties"].append(prop)
    lic = detect_license(root)
    main = {"type": "application", "name": project_name or root.name, "bom-ref": "root"}
    if lic:
        main["licenses"] = [{"license": {"id": lic}}]
    comps = sorted(components.values(), key=lambda c: c["purl"])
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": [{"name": "cellsbom", "version": "0.1.0"}],
            "component": main,
        },
        "components": comps,
        "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in comps]}],
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Emit a CycloneDX SBOM for a cellular network source tree.")
    ap.add_argument("path", type=Path)
    ap.add_argument("--name")
    ap.add_argument("-o", "--output", type=Path)
    args = ap.parse_args(argv)
    sbom = build_sbom(args.path.resolve(), args.name)
    out = json.dumps(sbom, indent=2)
    if args.output:
        args.output.write_text(out + "\n")
    else:
        print(out)
    print(f"{len(sbom['components'])} components", file=sys.stderr)


if __name__ == "__main__":
    main()
