# Contributing to AI-FW

Thank you for your interest in contributing to **AI-FW**! We welcome bug reports, new MCU/SoC family support, bus extractors, Device Tree improvements, and simulation test cases.

## Core Engineering Principles

1. **Zero Board-Name Hardcoding**: All pin maps, buses, power rails, memory maps, and Device Tree nodes must be derived generically from `HardwareContract/1` (`design.json` + `schematic.json`) and MCU family metadata — never branch on specific board names or reference designators.
2. **Zero Hallucinated Pins**: Generated C firmware must only reference pins via strong-typed `board_pin_t` handles (`BOARD_PIN_*` / `BOARD_SIG_*`) emitted into `include/board_contract.h`. All code must pass `audit_pin_contract` with `0` violations.
3. **Honest Toolchain & Coverage Reporting**: Missing cross-compilers, `dtc`, or QEMU binaries must be reported truthfully as `not_installed` — never fabricate binaries or pass results. Incomplete physical bus wiring (e.g., partial TMDS lanes) must be disclosed honestly via `signal_coverage` and `missing_signals`.
4. **Warning-Free Builds**: All freestanding C11 sources must compile with `-std=c11 -ffreestanding -Wall -Wextra -Werror -O2` and zero hosted `libc` leaks; all Device Tree sources and Zephyr overlays must compile cleanly through `dtc` with `0` warnings.

## Development Setup

```bash
git clone https://github.com/NoOneAhead/AI-FW.git
cd AI-FW
python -m pip install -e ".[test]"
```

Optional embedded toolchains (automatically probed via `python -m aifw toolchains`):
- Host `gcc`, `size`, `objdump` (MinGW-w64 on Windows / GNU binutils on Linux & macOS)
- `arm-none-eabi-gcc` (ARM Cortex-M bare-metal cross-compiler, `objcopy`, `size`, `objdump`)
- `aarch64-none-elf-gcc` (ARM64 freestanding cross-compiler)
- `dtc` (Device Tree Compiler `1.6+`)
- `qemu-system-arm` (Cortex-M machine-code SIL execution)

## Running Tests

The integration test suite discovers sibling [`AI-EDA`](https://github.com/NoOneAhead/AI-EDA) benchmark boards automatically from `../AI-EDA/build` or the `AI_EDA_ROOT` environment variable:

```bash
# Optional: point to a custom AI-EDA checkout
export AI_EDA_ROOT=/path/to/AI-EDA

# Run full positive + negative tamper + MCP + QEMU SIL test suite
pytest -v
```

## Pull Request Checklist

- [ ] No hardcoded local paths, machine usernames, credentials, or board-name special cases
- [ ] All positive and negative tamper tests pass (`pytest -v`)
- [ ] Zero static DRC errors/warnings, zero static audit violations, zero compiler/DTC warnings
- [ ] Updated `CHANGELOG.md` and `README.md` when adding user-visible capabilities
