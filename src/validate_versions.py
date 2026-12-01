#!/usr/bin/env python3
"""
Version Validation Script

Validates that all version strings match across:
- pyproject.toml
- .claude-plugin/plugin.json
- .claude-plugin/marketplace.json
- .codex-plugin/plugin.json
- skills/codeguard/SKILL.md (when a version is declared)
"""

import json
import re
import sys
import tomllib
from pathlib import Path
from typing import NamedTuple

import yaml


class VersionCheck(NamedTuple):
    """Result of a version check."""

    file: str
    expected: str
    found: str
    matches: bool


def get_pyproject_version(root: Path) -> str:
    """Get version from pyproject.toml."""
    pyproject_path = root / "pyproject.toml"
    with open(pyproject_path, "rb") as f:
        data = tomllib.load(f)
    return data["project"]["version"]


def get_plugin_version(root: Path) -> str:
    """Get version from the Claude Code plugin manifest."""
    plugin_path = root / ".claude-plugin" / "plugin.json"
    with open(plugin_path, encoding="utf-8") as f:
        data = json.load(f)
    return data["version"]


def get_codex_plugin_version(root: Path) -> str:
    """Get version from the Codex plugin.json."""
    plugin_path = root / ".codex-plugin" / "plugin.json"
    with open(plugin_path, encoding="utf-8") as f:
        data = json.load(f)
    return data["version"]


def get_marketplace_version(root: Path) -> str:
    """Get version from the Claude Code marketplace entry."""
    marketplace_path = root / ".claude-plugin" / "marketplace.json"
    with open(marketplace_path, encoding="utf-8") as f:
        data = json.load(f)
    return data["plugins"][0]["version"]


def _read_front_matter_value(path: Path, key: str) -> str | None:
    """Read an optional metadata field, with a legacy top-level fallback."""
    content = path.read_text(encoding="utf-8")
    front_matter_match = re.match(
        r"^---[ \t]*\n(.*?)\n---[ \t]*(?:\n|$)", content, re.DOTALL
    )
    if not front_matter_match:
        raise ValueError(f"Missing front matter in {path}")
    try:
        front_matter = yaml.safe_load(front_matter_match.group(1))
    except yaml.YAMLError as exc:
        raise ValueError(f"Invalid YAML front matter in {path}") from exc
    if not isinstance(front_matter, dict):
        raise ValueError(f"Front matter must be a YAML mapping in {path}")

    metadata = front_matter.get("metadata", {})
    if not isinstance(metadata, dict):
        raise ValueError(f"metadata must be a YAML mapping in {path}")
    if key in metadata:
        value = metadata[key]
    elif key in front_matter:
        value = front_matter[key]
    else:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string in {path}")
    return value


def get_skill_codeguard_version(root: Path) -> str | None:
    """Read a nested or legacy skill version, or None when none is declared."""
    skill_path = root / "skills" / "codeguard" / "SKILL.md"
    return _read_front_matter_value(skill_path, "codeguard-version")


def validate_versions(
    expected_version: str, root: Path | None = None
) -> list[VersionCheck]:
    """
    Validate all versions match the expected version.

    Args:
        expected_version: The version to validate against (e.g., from git tag)
        root: Project root directory (defaults to parent of this script)

    Returns:
        List of VersionCheck results
    """
    if root is None:
        root = Path(__file__).parent.parent

    checks = [
        VersionCheck(
            "pyproject.toml", expected_version, get_pyproject_version(root), False
        ),
        VersionCheck(
            ".claude-plugin/plugin.json",
            expected_version,
            get_plugin_version(root),
            False,
        ),
        VersionCheck(
            ".claude-plugin/marketplace.json",
            expected_version,
            get_marketplace_version(root),
            False,
        ),
        VersionCheck(
            ".codex-plugin/plugin.json",
            expected_version,
            get_codex_plugin_version(root),
            False,
        ),
    ]
    skill_version = get_skill_codeguard_version(root)
    if skill_version is not None:
        checks.append(
            VersionCheck(
                "skills/codeguard/SKILL.md", expected_version, skill_version, False
            )
        )

    # Update matches field
    return [
        VersionCheck(c.file, c.expected, c.found, c.expected == c.found) for c in checks
    ]


def main() -> int:
    """Main entry point for CLI."""
    if len(sys.argv) != 2:
        print("Usage: validate_versions.py <expected_version>")
        print("Example: validate_versions.py 1.0.0")
        return 1

    expected_version = sys.argv[1]
    results = validate_versions(expected_version)

    # Print results
    all_match = True
    for check in results:
        if check.matches:
            print(f"✅ {check.file}: {check.found}")
        else:
            print(f"❌ {check.file}: expected {check.expected}, found {check.found}")
            all_match = False

    if all_match:
        print(f"\n✅ All versions match: {expected_version}")
        return 0
    else:
        print(f"\n❌ Version mismatch detected!")
        return 1


if __name__ == "__main__":
    sys.exit(main())
