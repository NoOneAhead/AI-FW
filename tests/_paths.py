"""Portable discovery of sibling AI-EDA benchmark build directories for tests."""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def resolve_ai_eda_build_dir() -> Path:
    """Resolve `AI-EDA/build` via `AI_EDA_ROOT` env var or sibling checkout `../AI-EDA/build`."""
    env_root = os.environ.get("AI_EDA_ROOT", "").strip()
    if env_root:
        return Path(env_root).resolve() / "build"
    return REPO_ROOT.parent / "AI-EDA" / "build"


AI_EDA_BUILD = resolve_ai_eda_build_dir()
RPI5_DIR = AI_EDA_BUILD / "raspberry-pi-5-8L"
STM32_DIR = AI_EDA_BUILD / "stm32-industrial-can-rs485-usbc-4L"
LINUX_SBC_DIR = AI_EDA_BUILD / "linux-sbc-8L"
