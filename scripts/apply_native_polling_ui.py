#!/usr/bin/env python3
"""Stage the native polling Vue source in a clean, pinned RepeaterUI checkout.

This does not edit the installed generated bundle or push anything upstream.
"""
import argparse
import subprocess
from pathlib import Path

BASE = "b5f0e322e69240878db57352bdaac9fe011f30c3"
ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ui_source", type=Path)
    args = parser.parse_args()
    source = args.ui_source.resolve()
    commit = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    if commit != BASE:
        parser.error("Use the pinned UI source commit " + BASE)
    if subprocess.check_output(["git", "-C", str(source), "status", "--porcelain"], text=True).strip():
        parser.error("Use a clean UI source checkout")
    component = source / "src/components/configuration/NativePollingSettings.vue"
    parent = component.with_name("LetsMeshSettings.vue")
    original = parent.read_text()
    if component.exists() or "NativePollingSettings" in original:
        parser.error("Polling overlay already applied")
    marker = "    <!-- ── Neighbour Publishing"
    if original.count(marker) != 1:
        parser.error("UI layout changed; review the integration manually")
    patched = original.replace(
        '<script setup lang="ts">', '<script setup lang="ts">\nimport NativePollingSettings from "./NativePollingSettings.vue";', 1
    ).replace(marker, '    <NativePollingSettings :disabled="isGlobalEditing" />\n\n' + marker, 1)
    component.write_bytes((ROOT / "ui-overlay/NativePollingSettings.vue").read_bytes())
    parent.write_text(patched)


if __name__ == "__main__":
    main()
