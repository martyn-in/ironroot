"""Scanner module interfaces and shared scan context."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from backend.config import Settings
from backend.models import Finding, InventoryFile


@dataclass(frozen=True)
class ScanContext:
    """Read-only context passed to each static scanner module."""

    scan_id: str
    firmware_path: Path
    extracted_dir: Path
    inventory: list[InventoryFile]
    settings: Settings


class BaseScanner(Protocol):
    name: str

    def run(self, context: ScanContext) -> list[Finding]:
        ...
