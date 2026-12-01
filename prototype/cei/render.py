"""Format dispatch."""
from __future__ import annotations

from . import render_cdx, render_csaf
from .model import Case, View

FORMATS = ("csaf", "cdx")


def render(case: Case, view: View, fmt: str, recipient_id: str, marking: str | None = None) -> dict:
    """Serialize exactly the selected evidence; nothing outside the view is added
    (the vulnerability identifier appears only if its evidence unit is released).
    ``marking`` is the release's TLP label (policy/marking.dmn)."""
    if fmt == "csaf":
        return render_csaf.render(case, view, recipient_id, marking)
    if fmt == "cdx":
        return render_cdx.render(case, view, recipient_id, marking)
    raise ValueError(f"unknown format {fmt}")
