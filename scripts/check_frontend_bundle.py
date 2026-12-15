#!/usr/bin/env python3
"""Record/verify the standalone UI build shipped in backend packages (no Node/network)."""

import argparse
import hashlib
import json
import re
import shutil
import subprocess  # nosec B404 - maintainer-only CLI uses read-only Git commands, no shell
from pathlib import Path

REPOSITORY = "https://github.com/openhop-dev/openHop_RepeaterUI"
OVERLAY_REPOSITORY = "https://github.com/Bjorkan/openhop_repeater"
OVERLAY_BASE = "b5f0e322e69240878db57352bdaac9fe011f30c3"
OVERLAY_FILES = ("ui-overlay/NativePollingSettings.vue", "scripts/apply_native_polling_ui.py")
MANIFEST = "frontend-build.json"
DEFAULT_ROOT = Path(__file__).resolve().parents[1] / "repeater/web/html"


def file_digests(root):
    """Inventory the entire generated output, excluding its self-describing manifest."""
    result = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Frontend symlink is not a generated asset: {path}")
        if path.is_file() and path != root / MANIFEST:
            result[path.relative_to(root).as_posix()] = hashlib.sha256(
                path.read_bytes()
            ).hexdigest()
    return result


def record_source(root, source):
    """Record a clean source checkout after the maintainer has built/staged its output."""

    git_path = shutil.which("git")
    if git_path is None:
        raise ValueError("Git is required to record UI source provenance")

    def git(*args):
        # Fixed read-only subcommands; the checkout is an argv operand, never shell text.
        return subprocess.check_output(  # nosec B603
            [git_path, "-C", str(source), *args], text=True
        ).strip()

    if git("status", "--porcelain"):
        raise ValueError("Build provenance requires a clean RepeaterUI source checkout")
    commit = git("rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected a full UI source commit")
    manifest = {
        "schema_version": 1,
        "source": {
            "repository": REPOSITORY,
            "commit": commit,
            "package_lock_sha256": hashlib.sha256(
                (source / "package-lock.json").read_bytes()
            ).hexdigest(),
        },
        "files": file_digests(root),
    }
    (root / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def record_overlay(root, source, backend):
    """Record the exact upstream base and committed fork overlay, not a fictional UI commit."""
    def git(directory, *args):
        return subprocess.check_output(
            ["git", "-C", str(directory), *args], text=True
        ).strip()

    if git(source, "rev-parse", "HEAD") != OVERLAY_BASE:
        raise ValueError("Unexpected upstream UI base")
    # These are the only intentional source modifications.
    changed = set(git(source, "diff", "--name-only", "HEAD").splitlines())
    untracked = set(git(source, "ls-files", "--others", "--exclude-standard").splitlines())
    expected = "src/components/configuration/NativePollingSettings.vue"
    parent = "src/components/configuration/LetsMeshSettings.vue"
    if changed != {parent} or untracked != {expected}:
        raise ValueError("Unexpected UI source modifications")
    if (source / expected).read_bytes() != (backend / OVERLAY_FILES[0]).read_bytes():
        raise ValueError("Overlay component does not match the committed source")
    original = subprocess.check_output(
        ["git", "-C", str(source), "show", f"HEAD:{parent}"], text=True
    )
    marker = "    <!-- ── Neighbour Publishing"
    intended = original.replace(
        '<script setup lang="ts">', '<script setup lang="ts">\nimport NativePollingSettings from "./NativePollingSettings.vue";', 1
    ).replace(marker, '    <NativePollingSettings :disabled="isGlobalEditing" />\n\n' + marker, 1)
    if (source / parent).read_text() != intended:
        raise ValueError("UI parent does not match the expected overlay")
    if git(backend, "status", "--porcelain", "--", *OVERLAY_FILES):
        raise ValueError("Overlay files must be committed")
    commit = git(backend, "rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("Expected a full overlay commit")
    manifest = {
        "schema_version": 2,
        "source": {
            "repository": REPOSITORY, "commit": OVERLAY_BASE,
            "package_lock_sha256": hashlib.sha256(
                (source / "package-lock.json").read_bytes()
            ).hexdigest(),
            "overlay": {
                "repository": OVERLAY_REPOSITORY, "commit": commit,
                "files": {name: hashlib.sha256((backend / name).read_bytes()).hexdigest()
                          for name in OVERLAY_FILES},
            },
        },
        "files": file_digests(root),
    }
    (root / MANIFEST).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")


def check_bundle(root):
    """Fail closed on missing, stale or additional generated assets."""
    manifest = json.loads((root / MANIFEST).read_text())
    source = manifest["source"]
    if manifest["schema_version"] not in (1, 2) or source["repository"] != REPOSITORY:
        raise ValueError("Unsupported frontend provenance")
    if manifest["schema_version"] == 2:
        overlay = source.get("overlay", {})
        if (source["commit"] != OVERLAY_BASE or overlay.get("repository") != OVERLAY_REPOSITORY
            or not re.fullmatch(r"[0-9a-f]{40}", overlay.get("commit", ""))
            or set(overlay.get("files", {})) != set(OVERLAY_FILES)
            or any(not re.fullmatch(r"[0-9a-f]{64}", digest)
                   for digest in overlay["files"].values())):
            raise ValueError("Invalid native polling overlay provenance")
        backend = Path(__file__).resolve().parents[1]
        for name, digest in overlay["files"].items():
            if (backend / name).is_file() and hashlib.sha256((backend / name).read_bytes()).hexdigest() != digest:
                raise ValueError("Native polling overlay has changed; rebuild the UI")
    if not re.fullmatch(r"[0-9a-f]{40}", source["commit"]):
        raise ValueError("Missing full RepeaterUI source commit")
    if not re.fullmatch(r"[0-9a-f]{64}", source["package_lock_sha256"]):
        raise ValueError("Missing UI lockfile digest")
    if source.get("dirty", False) is not False:
        raise ValueError("Frontend was built from uncommitted UI source; commit and rebuild")
    actual = file_digests(root)
    if not actual or actual != manifest["files"]:
        raise ValueError(
            "Frontend assets differ from the recorded build; rebuild the complete bundle"
        )
    index = (root / "index.html").read_text()
    entries = re.findall(r"""(?:src|href)=["'](/assets/[^"']+)["']""", index)
    if not entries or not any(entry.endswith(".js") for entry in entries):
        raise ValueError("Frontend index has no JavaScript entry point")
    for entry in entries:
        if entry.lstrip("/") not in actual:
            raise ValueError(f"Frontend index references a missing asset: {entry}")
    return source["commit"], len(actual)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=DEFAULT_ROOT, help="Staged/installed UI directory"
    )
    parser.add_argument(
        "--record-source", type=Path, help="Record the clean UI checkout just built"
    )
    parser.add_argument("--record-overlay", type=Path, help="Record a staged native polling UI checkout")
    args = parser.parse_args()
    try:
        if args.record_overlay:
            if args.record_source:
                raise ValueError("Choose one source provenance mode")
            record_overlay(args.root, args.record_overlay, Path(__file__).resolve().parents[1])
        elif args.record_source:
            record_source(args.root, args.record_source)
        commit, count = check_bundle(args.root)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"Frontend bundle verification failed: {exc}\n")
    print(f"Verified {count} frontend files from RepeaterUI {commit}")


if __name__ == "__main__":
    main()
