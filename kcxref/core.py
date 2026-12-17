from __future__ import annotations

import bisect
import json
import os
from collections.abc import Iterable
from pathlib import Path
from typing import Any

MASK64 = (1 << 64) - 1


def parse_address(value: int | str) -> int:
    if isinstance(value, int):
        return value & MASK64
    return int(value.strip(), 0) & MASK64


def format_address(value: int) -> str:
    return f"0x{value & MASK64:016x}"


def to_sql_i64(value: int) -> int:
    value &= MASK64
    return value - (1 << 64) if value >= (1 << 63) else value


def from_sql_i64(value: int) -> int:
    return value + (1 << 64) if value < 0 else value


def load_json(path: str | Path) -> Any:
    with Path(path).open("r", encoding="utf-8") as handle:
        return json.load(handle)


def save_json(path: str | Path, value: Any) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(f".{destination.name}.{os.getpid()}.tmp")
    with temporary.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, sort_keys=True)
        handle.write("\n")
    temporary.replace(destination)


class RangeSet:
    """Sorted, non-overlapping [start, end) ranges with an O(log n) membership test."""

    def __init__(self, ranges: Iterable[tuple[int, int]] = ()):
        merged: list[list[int]] = []
        for start, end in sorted((s, e) for s, e in ranges if e > s):
            if merged and start <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        self.starts = [item[0] for item in merged]
        self.ends = [item[1] for item in merged]

    def __contains__(self, address: int) -> bool:
        index = bisect.bisect_right(self.starts, address) - 1
        return index >= 0 and address < self.ends[index]

    def overlaps(self, start: int, end: int) -> bool:
        """True when [start, end) shares an address with a range."""
        index = bisect.bisect_right(self.ends, start)
        return index < len(self.starts) and self.starts[index] < end

    def __iter__(self):
        return iter(zip(self.starts, self.ends))

    def __len__(self) -> int:
        return len(self.starts)

    def __bool__(self) -> bool:
        return bool(self.starts)


class Interval:
    """Map addresses to the label of the non-overlapping range that contains them."""

    def __init__(self, items: Iterable[tuple[int, int, Any]]):
        ordered = sorted((item for item in items if item[1] > item[0]), key=lambda item: item[0])
        self.starts = [item[0] for item in ordered]
        self.items = ordered

    def get(self, address: int) -> Any:
        index = bisect.bisect_right(self.starts, address) - 1
        if index >= 0 and address < self.items[index][1]:
            return self.items[index][2]
        return None
