"""Static Pin-Contract Auditor, Real Freestanding Compiler, Size/Objdump Analyzer & VHIL Runner.

Guarantees:
  1. Zero hardcoded/hallucinated pins across all `.c`, `.h`, and `.dts` files.
  2. Zero stale or tampered SHA256 contract hashes or modified pin numbers.
  3. Real `gcc -std=c11 -ffreestanding -Wall -Wextra -Werror -O2` object builds
     with genuine `size`/`objdump` Flash & RAM footprints.
  4. Honest toolchain probing (`not_installed` when cross-compilers / QEMU / dtc are absent).
  5. Automated register/bus-level VHIL closed-loop testbench execution & structured JSON report.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from .contract import CONTRACT_SCHEMA, verify_contract_hash
from .cortex_m import cortex_m_target_spec, is_cortex_m_contract, run_qemu_arm_sil

REPORT_SCHEMA = "FirmwareValidationReport/1"

HOSTED_LIBC_FORBIDDEN = {
    "printf",
    "fprintf",
    "sprintf",
    "snprintf",
    "puts",
    "putchar",
    "malloc",
    "calloc",
    "realloc",
    "free",
    "fopen",
    "fread",
    "fwrite",
    "exit",
    "abort",
    "system",
}


def _run_cmd(
    argv: list[str], cwd: Path | None = None, timeout: int = 30
) -> dict[str, Any]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        argv,
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "cmd": argv,
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "elapsed_ms": elapsed_ms,
    }


def probe_toolchains() -> dict[str, dict[str, Any]]:
    """Honestly probe host and target embedded toolchains without fabricating missing tools."""
    tools = [
        ("gcc", "host_c_compiler"),
        ("size", "binary_size_tool"),
        ("objdump", "object_inspector"),
        ("cmake", "build_generator"),
        ("ninja", "build_executor"),
        ("arm-none-eabi-gcc", "cross_cc_arm_cortex_m"),
        ("aarch64-none-elf-gcc", "cross_cc_aarch64"),
        ("qemu-system-arm", "emulator_arm"),
        ("qemu-system-aarch64", "emulator_aarch64"),
        ("dtc", "device_tree_compiler"),
    ]
    result: dict[str, dict[str, Any]] = {}
    for name, role in tools:
        exe = shutil.which(name)
        if not exe:
            result[name] = {
                "role": role,
                "status": "not_installed",
                "path": None,
                "version": None,
            }
            continue
        ver_line = None
        try:
            res = _run_cmd([exe, "--version"], timeout=10)
            out = (res["stdout"] or res["stderr"]).strip()
            if out:
                ver_line = out.splitlines()[0].strip()
        except Exception:
            ver_line = None
        result[name] = {
            "role": role,
            "status": "installed",
            "path": exe,
            "version": ver_line,
        }
    return result


def _strip_c_comments_and_strings(src: str) -> str:
    """Replace C comments and string literals with spaces while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
        elif ch == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
        elif ch in ('"', "'"):
            quote = ch
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if src[i] == quote:
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _line_number(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _audit_board_contract_h(
    contract: dict[str, Any], header_path: Path
) -> tuple[list[dict[str, Any]], set[str], set[str]]:
    """Verify `board_contract.h` hash lock, pin numbers, clocks, and typed pin macros."""
    violations: list[dict[str, Any]] = []
    known_pin_macros: set[str] = set()
    known_sig_macros: set[str] = set()

    if not header_path.is_file():
        violations.append(
            {
                "code": "missing_contract_header",
                "file": str(header_path),
                "message": "Required include/board_contract.h is missing",
            }
        )
        return violations, known_pin_macros, known_sig_macros

    text = header_path.read_text(encoding="utf-8")

    # 1. Verify SHA256 hash locks
    expected_hashes = {
        "BOARD_CONTRACT_SHA256": contract["contract_sha256"],
        "BOARD_DESIGN_SHA256": contract["source_evidence"]["design_sha256"],
        "BOARD_SCHEMATIC_SHA256": contract["source_evidence"].get("schematic_sha256") or "",
    }
    for macro, exp_val in expected_hashes.items():
        m = re.search(rf'^\s*#define\s+{macro}\s+"([^"]*)"', text, re.MULTILINE)
        if not m:
            violations.append(
                {
                    "code": "missing_contract_hash",
                    "file": "include/board_contract.h",
                    "macro": macro,
                    "message": f"Missing {macro} hash lock in include/board_contract.h",
                }
            )
        elif m.group(1) != exp_val:
            violations.append(
                {
                    "code": "stale_or_tampered_contract_hash",
                    "file": "include/board_contract.h",
                    "line": _line_number(text, m.start()),
                    "macro": macro,
                    "found": m.group(1),
                    "expected": exp_val,
                    "message": f"{macro} mismatch in board_contract.h (found={m.group(1)[:16]}..., expected={exp_val[:16]}...)",
                }
            )

    # 2. Verify every BOARD_PIN_* macro 1-to-1 against hardware_contract.json
    expected_pins: dict[str, int] = {
        p["macro_name"]: int(p["pin_num"])
        for p in contract["mcu"]["pins"]
        if p.get("pin_num") is not None
    }
    found_pins: dict[str, int] = {}
    for m in re.finditer(
        r"^\s*#define\s+(BOARD_PIN_[A-Z0-9_]+)\s+([^\r\n/]+)", text, re.MULTILINE
    ):
        macro = m.group(1)
        raw_expr = m.group(2).strip()
        num_m = re.match(r"^(\d+)[uUlL]*$", raw_expr)
        if not num_m:
            violations.append(
                {
                    "code": "invalid_pin_macro_value",
                    "file": "include/board_contract.h",
                    "line": _line_number(text, m.start()),
                    "macro": macro,
                    "found": raw_expr,
                    "message": f"Pin macro {macro} has non-integer definition '{raw_expr}'",
                }
            )
            continue
        val = int(num_m.group(1))
        found_pins[macro] = val
        known_pin_macros.add(macro)
        if macro not in expected_pins:
            violations.append(
                {
                    "code": "hallucinated_pin_macro",
                    "file": "include/board_contract.h",
                    "line": _line_number(text, m.start()),
                    "macro": macro,
                    "found": val,
                    "message": f"Pin macro {macro}={val} does not exist in hardware_contract.json",
                }
            )
        elif val != expected_pins[macro]:
            violations.append(
                {
                    "code": "tampered_pin_number",
                    "file": "include/board_contract.h",
                    "line": _line_number(text, m.start()),
                    "macro": macro,
                    "found": val,
                    "expected": expected_pins[macro],
                    "message": f"Pin macro {macro} tampered: header has {val}, hardware contract requires {expected_pins[macro]}",
                }
            )

    for exp_macro, exp_val in sorted(expected_pins.items()):
        if exp_macro not in found_pins:
            violations.append(
                {
                    "code": "missing_contract_pin",
                    "file": "include/board_contract.h",
                    "macro": exp_macro,
                    "expected": exp_val,
                    "message": f"Contract pin macro {exp_macro} (pin {exp_val}) missing from board_contract.h",
                }
            )

    # 3. Verify BOARD_SIG_* only wrap valid BOARD_PIN_* macros (not raw integers!)
    for m in re.finditer(
        r"^\s*#define\s+(BOARD_SIG_[A-Z0-9_]+)\s+([^\r\n/]+)", text, re.MULTILINE
    ):
        sig_macro = m.group(1)
        expr = m.group(2).strip()
        known_sig_macros.add(sig_macro)
        expected_pin_macro = sig_macro.replace("BOARD_SIG_", "BOARD_PIN_", 1)
        if expr != f"BOARD_MAKE_PIN_({expected_pin_macro})":
            violations.append(
                {
                    "code": "tampered_signal_handle",
                    "file": "include/board_contract.h",
                    "line": _line_number(text, m.start()),
                    "macro": sig_macro,
                    "found": expr,
                    "expected": f"BOARD_MAKE_PIN_({expected_pin_macro})",
                    "message": f"Signal handle {sig_macro} does not bind strictly to {expected_pin_macro}",
                }
            )

    # 4. Verify clock frequency macros match hardware_contract.json
    for clk in contract.get("clocks", []):
        macro = clk["macro_name"]
        exp_hz = clk.get("frequency_hz") or 0
        m = re.search(rf"^\s*#define\s+{macro}\s+(\d+)[uUlL]*", text, re.MULTILINE)
        if not m:
            violations.append(
                {
                    "code": "missing_clock_macro",
                    "file": "include/board_contract.h",
                    "macro": macro,
                    "message": f"Clock macro {macro} missing from board_contract.h",
                }
            )
        elif int(m.group(1)) != exp_hz:
            violations.append(
                {
                    "code": "tampered_clock_frequency",
                    "file": "include/board_contract.h",
                    "line": _line_number(text, m.start()),
                    "macro": macro,
                    "found": int(m.group(1)),
                    "expected": exp_hz,
                    "message": f"Clock macro {macro} tampered: header has {m.group(1)} Hz, contract requires {exp_hz} Hz",
                }
            )

    return violations, known_pin_macros, known_sig_macros


def _extract_board_has_flags(header_text: str) -> dict[str, int]:
    flags: dict[str, int] = {}
    for m in re.finditer(r"^\s*#define\s+(BOARD_HAS_[A-Z0-9_]+)\s+([01])\b", header_text, re.MULTILINE):
        flags[m.group(1)] = int(m.group(2))
    return flags


def _mask_inactive_board_has_blocks(cleaned: str, has_flags: dict[str, int]) -> str:
    """Replace lines inside inactive `#if BOARD_HAS_*` preprocessor branches with blank lines."""
    if not has_flags:
        return cleaned
    out_lines: list[str] = []
    # Stack entries: (parent_active, this_branch_active)
    stack: list[tuple[bool, bool]] = []
    for line in cleaned.splitlines(keepends=True):
        stripped = line.strip()
        m_if = re.match(r"^#\s*if\s+(.+)$", stripped)
        m_elif = re.match(r"^#\s*elif\s+(.+)$", stripped)
        if m_if:
            parent_ok = all(b for _, b in stack)
            cond = _eval_board_has_expr(m_if.group(1), has_flags)
            cur_ok = parent_ok and (cond if cond is not None else True)
            stack.append((parent_ok, cur_ok))
            out_lines.append(line)
            continue
        if stripped.startswith("#ifdef") or stripped.startswith("#ifndef"):
            parent_ok = all(b for _, b in stack)
            stack.append((parent_ok, parent_ok))
            out_lines.append(line)
            continue
        if m_elif and stack:
            parent_ok, prev_ok = stack.pop()
            cond = _eval_board_has_expr(m_elif.group(1), has_flags)
            cur_ok = parent_ok and (not prev_ok) and (cond if cond is not None else True)
            stack.append((parent_ok, cur_ok))
            out_lines.append(line)
            continue
        if re.match(r"^#\s*else\b", stripped) and stack:
            parent_ok, prev_ok = stack.pop()
            stack.append((parent_ok, parent_ok and (not prev_ok)))
            out_lines.append(line)
            continue
        if re.match(r"^#\s*endif\b", stripped) and stack:
            stack.pop()
            out_lines.append(line)
            continue
        if all(b for _, b in stack):
            out_lines.append(line)
        else:
            out_lines.append("\n" if line.endswith("\n") else "")
    return "".join(out_lines)


def _eval_board_has_expr(expr: str, has_flags: dict[str, int]) -> bool | None:
    expr = expr.strip()
    if "BOARD_HAS_" not in expr:
        return None
    tokens = re.findall(r"BOARD_HAS_[A-Z0-9_]+|&&|\|\||!|\(|\)", expr)
    if not tokens:
        return None
    py_parts: list[str] = []
    for tok in tokens:
        if tok == "&&":
            py_parts.append("and")
        elif tok == "||":
            py_parts.append("or")
        elif tok == "!":
            py_parts.append("not")
        elif tok in ("(", ")"):
            py_parts.append(tok)
        elif tok.startswith("BOARD_HAS_"):
            py_parts.append("True" if has_flags.get(tok, 0) else "False")
        else:
            return None
    try:
        return bool(eval(" ".join(py_parts), {"__builtins__": {}}, {}))
    except Exception:
        return None


def _audit_c_or_h_file(
    rel_path: str,
    file_path: Path,
    known_pin_macros: set[str],
    known_sig_macros: set[str],
    has_flags: dict[str, int],
) -> list[dict[str, Any]]:
    """Audit any non-contract .c/.h file for hardcoded or hallucinated pin usage."""
    violations: list[dict[str, Any]] = []
    raw = file_path.read_text(encoding="utf-8")
    cleaned = _mask_inactive_board_has_blocks(_strip_c_comments_and_strings(raw), has_flags)

    # 1. Forbid defining pin macros outside board_contract.h
    for m in re.finditer(
        r"^\s*#\s*define\s+([A-Z0-9_]*(?:BOARD_PIN_|BOARD_SIG_|GPIO_PIN|_PIN\b|\bPIN_)[A-Z0-9_]*)\b",
        cleaned,
        re.MULTILINE,
    ):
        violations.append(
            {
                "code": "hardcoded_pin_macro",
                "file": rel_path,
                "line": _line_number(cleaned, m.start()),
                "symbol": m.group(1),
                "message": f"Pin macro '{m.group(1)}' must only be defined in board_contract.h",
            }
        )

    # 2. Forbid constructing raw board_pin_t compound literals or BOARD_MAKE_PIN_(<int>)
    for pat, code, desc in [
        (
            r"\(\s*board_pin_t\s*\)\s*\{[^}]*\d+[^}]*\}",
            "hardcoded_pin_literal",
            "Raw board_pin_t compound literal with bare integer outside board_contract.h",
        ),
        (
            r"\bBOARD_MAKE_PIN_\s*\(\s*\d+",
            "hardcoded_pin_literal",
            "BOARD_MAKE_PIN_() called with raw integer literal",
        ),
        (
            r"\bhal_(?:gpio_config_input|gpio_config_output|gpio_read|gpio_write|pwm_init|pwm_set_duty_permille|tach_read_pulses)\s*\(\s*(?:\(\s*board_pin_t\s*\)\s*\{)?\s*\d+",
            "hardcoded_hal_pin_call",
            "HAL GPIO/PWM/TACH call uses hardcoded numeric pin literal",
        ),
        (
            r"\bhal_spi_transfer\s*\([^,]+,\s*(?:\(\s*board_pin_t\s*\)\s*\{)?\s*\d+",
            "hardcoded_hal_pin_call",
            "HAL SPI transfer uses hardcoded numeric CS pin literal",
        ),
        (
            r"\.raw\s*=\s*\d+",
            "hardcoded_pin_raw_mutation",
            "Direct assignment of numeric literal to board_pin_t.raw",
        ),
        (
            r"\bgpio_(?:level|is_output)\s*\[\s*\d+\s*\]",
            "hardcoded_gpio_index",
            "Direct numeric pin index into GPIO array instead of BOARD_PIN_* constant",
        ),
    ]:
        for m in re.finditer(pat, cleaned):
            violations.append(
                {
                    "code": code,
                    "file": rel_path,
                    "line": _line_number(cleaned, m.start()),
                    "snippet": m.group(0).strip(),
                    "message": f"{desc}: '{m.group(0).strip()}'",
                }
            )

    # 3. Ensure every referenced BOARD_PIN_* / BOARD_SIG_* exists in contract
    for m in re.finditer(r"\b(BOARD_PIN_[A-Z0-9_]+)\b", cleaned):
        sym = m.group(1)
        if known_pin_macros and sym not in known_pin_macros:
            violations.append(
                {
                    "code": "hallucinated_pin_symbol",
                    "file": rel_path,
                    "line": _line_number(cleaned, m.start()),
                    "symbol": sym,
                    "message": f"Referenced pin symbol '{sym}' does not exist in board_contract.h",
                }
            )
    for m in re.finditer(r"\b(BOARD_SIG_[A-Z0-9_]+)\b", cleaned):
        sym = m.group(1)
        if known_sig_macros and sym not in known_sig_macros:
            violations.append(
                {
                    "code": "hallucinated_pin_symbol",
                    "file": rel_path,
                    "line": _line_number(cleaned, m.start()),
                    "symbol": sym,
                    "message": f"Referenced signal symbol '{sym}' does not exist in board_contract.h",
                }
            )

    return violations


def _extract_dts_node_blocks(text: str) -> list[dict[str, Any]]:
    """Extract labeled DTS node blocks (`label: node@addr { ... };`) with balanced braces."""
    blocks: list[dict[str, Any]] = []
    for m in re.finditer(
        r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_,.-]+(?:@[0-9a-fA-F]+)?)\s*\{",
        text,
        re.MULTILINE,
    ):
        label = m.group(1)
        node_name = m.group(2)
        brace_start = text.find("{", m.start())
        depth = 0
        i = brace_start
        n = len(text)
        while i < n:
            if text[i] == "{":
                depth += 1
            elif text[i] == "}":
                depth -= 1
                if depth == 0:
                    blocks.append(
                        {
                            "label": label,
                            "node_name": node_name,
                            "start": m.start(),
                            "line": _line_number(text, m.start()),
                            "body": text[brace_start + 1 : i],
                        }
                    )
                    break
            i += 1
    return blocks


def _audit_dts_file(
    contract: dict[str, Any], rel_path: str, dts_path: Path
) -> list[dict[str, Any]]:
    """Audit .dts for SHA256 contract hash lock, syntax balance, and exact pin compliance."""
    violations: list[dict[str, Any]] = []
    text = dts_path.read_text(encoding="utf-8")

    if not text.lstrip().startswith("/dts-v1/;"):
        violations.append(
            {
                "code": "dts_syntax_error",
                "file": rel_path,
                "message": "DTS file must begin with /dts-v1/;",
            }
        )

    cleaned = _strip_c_comments_and_strings(text)
    if cleaned.count("{") != cleaned.count("}") or cleaned.count("<") != cleaned.count(">"):
        violations.append(
            {
                "code": "dts_unbalanced_delimiters",
                "file": rel_path,
                "message": "DTS file has unbalanced '{'/'}' or '<'/'>' delimiters",
            }
        )

    # 1. Verify contract SHA256 lock inside DTS
    m_sha = re.search(r'aifw,contract-sha256\s*=\s*"([^"]*)"\s*;', text)
    if not m_sha:
        violations.append(
            {
                "code": "missing_dts_contract_hash",
                "file": rel_path,
                "message": "Missing aifw,contract-sha256 property in DTS",
            }
        )
    elif m_sha.group(1) != contract["contract_sha256"]:
        violations.append(
            {
                "code": "stale_or_tampered_dts_hash",
                "file": rel_path,
                "line": _line_number(text, m_sha.start()),
                "found": m_sha.group(1),
                "expected": contract["contract_sha256"],
                "message": "DTS aifw,contract-sha256 does not match hardware_contract.json",
            }
        )

    # 2. Verify every pin number in DTS belongs to the MCU's bound signal pins
    valid_mcu_signal_pins: set[int] = {
        int(p["pin_num"])
        for p in contract["mcu"]["pins"]
        if p.get("pin_num") is not None and p.get("signal_class") not in ("power", "ground")
    }
    pins_by_net = {
        p["net"]: int(p["pin_num"])
        for p in contract["mcu"]["pins"]
        if p.get("pin_num") is not None
    }

    pin_patterns = [
        (r"<&gpio\s+(\d+)\s+\d+>", "gpio_phandle"),
        (r"aifw,mcu-pin\s*=\s*<(\d+)>", "mcu_pin"),
        (r"aifw,pgood-pin\s*=\s*<(\d+)>", "pgood_pin"),
        (r"aifw,pwm-pin\s*=\s*<(\d+)>", "pwm_pin"),
        (r"aifw,tach-pin\s*=\s*<(\d+)>", "tach_pin"),
        (r"interrupts\s*=\s*<(\d+)\s+\d+>", "interrupt_pin"),
    ]
    for pat, kind in pin_patterns:
        for m in re.finditer(pat, text):
            pin_num = int(m.group(1))
            if pin_num not in valid_mcu_signal_pins:
                violations.append(
                    {
                        "code": "dts_hallucinated_pin",
                        "file": rel_path,
                        "line": _line_number(text, m.start()),
                        "kind": kind,
                        "pin": pin_num,
                        "message": f"DTS references pin {pin_num} ({kind}) which is not a valid bound MCU signal pin in hardware_contract.json",
                    }
                )

    for m in re.finditer(r"aifw,pins\s*=\s*<([0-9\s]+)>", text):
        for tok in m.group(1).split():
            pin_num = int(tok)
            if pin_num not in valid_mcu_signal_pins:
                violations.append(
                    {
                        "code": "dts_hallucinated_pin",
                        "file": rel_path,
                        "line": _line_number(text, m.start()),
                        "kind": "aifw,pins",
                        "pin": pin_num,
                        "message": f"DTS aifw,pins references pin {pin_num} which is not in hardware_contract.json",
                    }
                )

    # 3. Verify key semantic pin bindings in DTS match exact net pin (catches swaps between valid pins!)
    semantic_checks: list[tuple[str, str, str]] = [
        (r"aifw,pwm-pin\s*=\s*<(\d+)>", "FAN_PWM", "aifw,pwm-pin"),
        (r"aifw,tach-pin\s*=\s*<(\d+)>", "FAN_TACH", "aifw,tach-pin"),
        (r"sda-gpios\s*=\s*<&gpio\s+(\d+)\s+\d+>", "I2C1_SDA", "sda-gpios"),
        (r"scl-gpios\s*=\s*<&gpio\s+(\d+)\s+\d+>", "I2C1_SCL", "scl-gpios"),
    ]
    for pat, net_name, prop_name in semantic_checks:
        if net_name not in pins_by_net:
            continue
        exp = pins_by_net[net_name]
        for m in re.finditer(pat, text):
            got = int(m.group(1))
            if got != exp:
                violations.append(
                    {
                        "code": "dts_pin_mismatch",
                        "file": rel_path,
                        "line": _line_number(text, m.start()),
                        "property": prop_name,
                        "net": net_name,
                        "found": got,
                        "expected": exp,
                        "message": f"DTS {prop_name} has pin {got}, contract requires {exp} ({net_name})",
                    }
                )

    # 4. Verify fixed-clock frequencies in DTS match hardware_contract.json
    for clk in contract.get("clocks", []):
        ref = clk["ref"]
        exp_hz = clk.get("frequency_hz") or 0
        block_m = re.search(
            rf'clock-frequency\s*=\s*<(\d+)>\s*;[^}}]*aifw,part-ref\s*=\s*"{re.escape(ref)}"',
            text,
            re.DOTALL,
        )
        if block_m and int(block_m.group(1)) != exp_hz:
            violations.append(
                {
                    "code": "dts_clock_mismatch",
                    "file": rel_path,
                    "line": _line_number(text, block_m.start()),
                    "clock_ref": ref,
                    "found": int(block_m.group(1)),
                    "expected": exp_hz,
                    "message": f"DTS clock {ref} frequency {block_m.group(1)} Hz != contract {exp_hz} Hz",
                }
            )

    # 5. Verify every aifw,part-ref in DTS exists in hardware_contract.json
    valid_part_refs: set[str] = {str(contract["mcu"]["ref"])}
    for p in contract.get("peripherals", []):
        if p.get("ref"):
            valid_part_refs.add(str(p["ref"]))
    for clk in contract.get("clocks", []):
        if clk.get("ref"):
            valid_part_refs.add(str(clk["ref"]))
    for rail in contract.get("power_rails", []):
        for reg in rail.get("regulators", []):
            if reg.get("ref"):
                valid_part_refs.add(str(reg["ref"]))
    for blist in contract.get("buses", {}).values():
        for b in blist:
            for peer in b.get("peers", []):
                if peer.get("ref"):
                    valid_part_refs.add(str(peer["ref"]))

    for m in re.finditer(r'aifw,part-ref\s*=\s*"([^"]*)"\s*;', text):
        part_ref = m.group(1)
        if part_ref not in valid_part_refs:
            violations.append(
                {
                    "code": "dts_hallucinated_part_ref",
                    "file": rel_path,
                    "line": _line_number(text, m.start()),
                    "part_ref": part_ref,
                    "message": f"DTS aifw,part-ref '{part_ref}' does not exist in hardware_contract.json",
                }
            )

    # 6. Verify display/camera nodes (hdmi / dsi / csi) exact pins, peers, and signal_coverage
    blocks = _extract_dts_node_blocks(text)
    blocks_by_label = {b["label"]: b for b in blocks}
    expected_media_labels: set[str] = set()
    media_specs = (
        ("hdmi", "aifw,hdmi-tx"),
        ("dsi", "aifw,mipi-dsi"),
        ("csi", "aifw,mipi-csi"),
    )
    for btype, _compat in media_specs:
        for i, bus in enumerate(contract.get("buses", {}).get(btype, [])):
            raw_ident = re.sub(r"[^A-Za-z0-9]+", "_", bus["name"].strip()).strip("_").lower()
            label = raw_ident if re.fullmatch(rf"{btype}\d+", raw_ident) else f"{btype}{i}"
            expected_media_labels.add(label)
            expected_pins = {
                int(sig["mcu_pin_num"])
                for sig in bus.get("signals", {}).values()
                if sig.get("mcu_pin_num") is not None
            }
            expected_peers = {p["ref"] for p in bus.get("peers", []) if p.get("ref")}

            blk = blocks_by_label.get(label)
            if blk is None:
                violations.append(
                    {
                        "code": "dts_missing_bus_node",
                        "file": rel_path,
                        "bus_type": btype,
                        "bus": bus["name"],
                        "label": label,
                        "message": f"DTS is missing required {btype} node '{label}' for contract bus {bus['name']}",
                    }
                )
                continue

            body = blk["body"]
            m_pins = re.search(r"aifw,pins\s*=\s*<([0-9\s]+)>", body)
            found_pins = {int(tok) for tok in m_pins.group(1).split()} if m_pins else set()
            if found_pins != expected_pins:
                violations.append(
                    {
                        "code": "dts_bus_pin_mismatch",
                        "file": rel_path,
                        "line": blk["line"],
                        "bus_type": btype,
                        "bus": bus["name"],
                        "label": label,
                        "found": sorted(found_pins),
                        "expected": sorted(expected_pins),
                        "message": f"DTS {label} aifw,pins {sorted(found_pins)} != contract {sorted(expected_pins)}",
                    }
                )

            m_ref = re.search(r'aifw,part-ref\s*=\s*"([^"]*)"\s*;', body)
            if expected_peers:
                found_ref = m_ref.group(1) if m_ref else None
                if found_ref not in expected_peers:
                    violations.append(
                        {
                            "code": "dts_part_ref_mismatch",
                            "file": rel_path,
                            "line": blk["line"],
                            "bus_type": btype,
                            "bus": bus["name"],
                            "label": label,
                            "found": found_ref,
                            "expected": sorted(expected_peers),
                            "message": f"DTS {label} aifw,part-ref '{found_ref}' does not match contract peers {sorted(expected_peers)}",
                        }
                    )

            if btype == "hdmi" and bus.get("signal_coverage"):
                m_cov = re.search(r'aifw,signal-coverage\s*=\s*"([^"]*)"\s*;', body)
                found_cov = m_cov.group(1) if m_cov else None
                if found_cov != bus["signal_coverage"]:
                    violations.append(
                        {
                            "code": "dts_signal_coverage_mismatch",
                            "file": rel_path,
                            "line": blk["line"],
                            "bus": bus["name"],
                            "label": label,
                            "found": found_cov,
                            "expected": bus["signal_coverage"],
                            "message": f"DTS {label} aifw,signal-coverage '{found_cov}' != contract '{bus['signal_coverage']}'",
                        }
                    )

    media_compats = {compat for _, compat in media_specs}
    for blk in blocks:
        m_comp = re.search(r'compatible\s*=\s*"([^"]+)"', blk["body"])
        if m_comp and m_comp.group(1) in media_compats and blk["label"] not in expected_media_labels:
            violations.append(
                {
                    "code": "dts_hallucinated_bus_node",
                    "file": rel_path,
                    "line": blk["line"],
                    "label": blk["label"],
                    "compatible": m_comp.group(1),
                    "message": f"DTS node '{blk['label']}' ({m_comp.group(1)}) does not exist in hardware_contract.json",
                }
            )

    return violations


def audit_firmware(
    contract_or_path: dict[str, Any] | str | Path,
    firmware_dir: str | Path,
) -> dict[str, Any]:
    """Static pin-contract and SHA256 hash-lock audit across all .c/.h/.dts files."""
    if isinstance(contract_or_path, (str, Path)):
        contract = json.loads(Path(contract_or_path).read_text(encoding="utf-8"))
    else:
        contract = contract_or_path

    fw_root = Path(firmware_dir).resolve()
    violations: list[dict[str, Any]] = []
    scanned_files: list[str] = []

    # 0. Verify contract JSON integrity itself
    if contract.get("schema") != CONTRACT_SCHEMA:
        violations.append(
            {
                "code": "invalid_contract_schema",
                "message": f"Unexpected contract schema: {contract.get('schema')}",
            }
        )
    hash_ok, recorded, expected = verify_contract_hash(contract)
    if not hash_ok:
        violations.append(
            {
                "code": "contract_json_tampered",
                "recorded": recorded,
                "expected": expected,
                "message": "hardware_contract.json SHA256 self-check failed (file tampered or corrupted)",
            }
        )
    if not contract.get("static_checks", {}).get("ok", False):
        violations.append(
            {
                "code": "contract_drc_failed",
                "message": "Hardware contract contains unresolved static DRC errors",
            }
        )

    # 1. Audit board_contract.h
    header_path = fw_root / "include" / "board_contract.h"
    hdr_viols, known_pin_macros, known_sig_macros = _audit_board_contract_h(contract, header_path)
    violations.extend(hdr_viols)
    has_flags: dict[str, int] = {}
    if header_path.is_file():
        scanned_files.append("include/board_contract.h")
        has_flags = _extract_board_has_flags(header_path.read_text(encoding="utf-8"))

    # 2. Scan all other .c and .h files
    for ext in ("*.h", "*.c"):
        for fpath in sorted(fw_root.rglob(ext)):
            rel = fpath.relative_to(fw_root).as_posix()
            if rel == "include/board_contract.h":
                continue
            scanned_files.append(rel)
            violations.extend(
                _audit_c_or_h_file(rel, fpath, known_pin_macros, known_sig_macros, has_flags)
            )

    # 3. Scan all .dts files
    dts_files = sorted(fw_root.rglob("*.dts"))
    if not dts_files:
        violations.append(
            {
                "code": "missing_dts",
                "message": "No Device Tree Source (.dts) file found in firmware directory",
            }
        )
    for dpath in dts_files:
        rel = dpath.relative_to(fw_root).as_posix()
        scanned_files.append(rel)
        violations.extend(_audit_dts_file(contract, rel, dpath))

    return {
        "ok": len(violations) == 0,
        "contract_sha256": contract.get("contract_sha256"),
        "scanned_file_count": len(scanned_files),
        "scanned_files": scanned_files,
        "violation_count": len(violations),
        "violations": violations,
    }


def _parse_size_sysv(stdout: str) -> dict[str, int]:
    """Parse `size -A <obj>` section sizes (handles both ELF .rodata and COFF .rdata)."""
    text_b = 0
    rodata_b = 0
    data_b = 0
    bss_b = 0
    sections: dict[str, int] = {}
    for line in stdout.splitlines():
        m = re.match(r"^\s*(\.[A-Za-z0-9_.$]+)\s+(\d+)\s+", line)
        if not m:
            continue
        sec, sz = m.group(1), int(m.group(2))
        sections[sec] = sz
        if sec == ".text" or sec.startswith(".text."):
            text_b += sz
        elif sec in (".rodata", ".rdata") or sec.startswith((".rodata.", ".rdata.")):
            rodata_b += sz
        elif sec == ".data" or sec.startswith(".data."):
            data_b += sz
        elif sec == ".bss" or sec.startswith(".bss."):
            bss_b += sz
    return {
        "text_bytes": text_b,
        "rodata_bytes": rodata_b,
        "data_bytes": data_b,
        "bss_bytes": bss_b,
        "flash_bytes": text_b + rodata_b + data_b,
        "ram_bytes": data_b + bss_b,
        "sections": sections,
    }


def _parse_objdump_undefined_symbols(stdout: str) -> list[str]:
    """Extract undefined external symbols from `objdump -t` (supports ELF *UND* and PE/COFF sec 0)."""
    undef: list[str] = []
    for line in stdout.splitlines():
        if "*UND*" in line:
            parts = line.strip().split()
            if parts:
                sym = parts[-1].lstrip("_")
                if sym and sym not in undef:
                    undef.append(sym)
            continue
        # PE/COFF format: [ 33](sec  0)(fl 0x00)(ty   20)(scl   2) (nx 0) 0x... symbol_name
        m_coff = re.search(r"\(sec\s+0\).*\(scl\s+2\)\s+\(nx\s+\d+\)\s+0x[0-9a-fA-F]+\s+(\S+)", line)
        if m_coff:
            sym = m_coff.group(1)
            if sym and sym not in undef:
                undef.append(sym)
    return sorted(undef)


def _find_sibling_tool(cc_path: str, tool_name: str) -> str | None:
    """Resolve a target binutils executable via PATH first, then alongside the compiler."""
    exe = shutil.which(tool_name)
    if exe:
        return exe
    cc_parent = Path(cc_path).parent
    for suffix in ("", ".exe"):
        candidate = cc_parent / f"{tool_name}{suffix}"
        if candidate.is_file():
            return str(candidate)
    return None


def _compile_freestanding_objects(
    cc_bin: str,
    size_bin: str | None,
    objdump_bin: str | None,
    fw_root: Path,
    inc_dir: Path,
    out_obj: Path,
    core_sources: list[str],
    cflags: list[str],
) -> tuple[bool, list[dict[str, Any]], list[Path], dict[str, int], list[dict[str, Any]]]:
    """Compile core freestanding C11 sources and gather real size/objdump metrics."""
    out_obj.mkdir(parents=True, exist_ok=True)
    obj_reports: list[dict[str, Any]] = []
    obj_paths: list[Path] = []
    totals = {
        "text_bytes": 0,
        "rodata_bytes": 0,
        "data_bytes": 0,
        "bss_bytes": 0,
        "flash_bytes": 0,
        "ram_bytes": 0,
    }
    compile_ok = True
    libc_leaks: list[dict[str, Any]] = []

    for rel_src in core_sources:
        src_path = fw_root / rel_src
        obj_path = out_obj / f"{src_path.stem}.o"
        cmd = [
            cc_bin,
            *cflags,
            f"-I{inc_dir}",
            "-c",
            str(src_path),
            "-o",
            str(obj_path),
        ]
        res = _run_cmd(cmd, cwd=fw_root)
        entry: dict[str, Any] = {
            "source": rel_src,
            "object": obj_path.name,
            "compiled": res["returncode"] == 0,
            "elapsed_ms": res["elapsed_ms"],
            "stderr": res["stderr"].strip(),
        }
        if res["returncode"] != 0:
            compile_ok = False
            obj_reports.append(entry)
            continue

        obj_paths.append(obj_path)
        if size_bin:
            sz_res = _run_cmd([size_bin, "-A", str(obj_path)])
            sz_parsed = _parse_size_sysv(sz_res["stdout"])
            entry["footprint"] = {k: v for k, v in sz_parsed.items() if k != "sections"}
            entry["sections"] = sz_parsed["sections"]
            for k in totals:
                totals[k] += sz_parsed[k]
        if objdump_bin:
            od_hdr = _run_cmd([objdump_bin, "-h", str(obj_path)])
            od_sym = _run_cmd([objdump_bin, "-t", str(obj_path)])
            undef = _parse_objdump_undefined_symbols(od_sym["stdout"])
            entry["objdump_section_count"] = sum(
                1 for ln in od_hdr["stdout"].splitlines() if re.match(r"^\s*\d+\s+\.", ln)
            )
            entry["undefined_symbols"] = undef
            leaked = sorted(set(undef) & HOSTED_LIBC_FORBIDDEN)
            if leaked:
                libc_leaks.append({"source": rel_src, "forbidden_libc_symbols": leaked})
                compile_ok = False
        obj_reports.append(entry)

    return compile_ok, obj_reports, obj_paths, totals, libc_leaks


def _build_cortex_m_baremetal_image(
    contract: dict[str, Any],
    fw_root: Path,
    out_obj: Path,
    arm_gcc: str,
    size_bin: str | None,
    objdump_bin: str | None,
) -> dict[str, Any]:
    """Compile and link real flashable Cortex-M bare-metal .elf / .bin / .hex with .aifw_manifest."""
    spec = cortex_m_target_spec(contract)
    cpu = spec["cpu"]
    linker_ld = fw_root / "arch" / "linker.ld"
    startup_s = fw_root / "arch" / "startup_cortex_m.S"
    inc_dir = fw_root / "include"

    if not linker_ld.is_file() or not startup_s.is_file():
        return {
            "ok": False,
            "status": "error",
            "error": "Missing arch/linker.ld or arch/startup_cortex_m.S",
        }

    objcopy_bin = _find_sibling_tool(arm_gcc, "arm-none-eabi-objcopy")
    bm_obj_dir = out_obj / "baremetal"
    bm_obj_dir.mkdir(parents=True, exist_ok=True)

    c_sources = [
        "src/power_seq.c",
        "src/thermal_fan.c",
        "src/peripherals.c",
        "src/main.c",
        "src/factory_test.c",
        "src/mcu_bsp.c",
    ]
    c_flags = [
        f"-mcpu={cpu}",
        "-mthumb",
        "-std=c11",
        "-ffreestanding",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O2",
        "-ffunction-sections",
        "-fdata-sections",
    ]

    compiled_objs: list[Path] = []
    compile_errors: list[dict[str, Any]] = []
    libc_leaks: list[dict[str, Any]] = []

    # 1. Assemble startup_cortex_m.S
    startup_o = bm_obj_dir / "startup_cortex_m.o"
    sres = _run_cmd(
        [arm_gcc, f"-mcpu={cpu}", "-mthumb", "-c", str(startup_s), "-o", str(startup_o)],
        cwd=fw_root,
    )
    if sres["returncode"] != 0:
        compile_errors.append({"source": "arch/startup_cortex_m.S", "stderr": sres["stderr"].strip()})
    else:
        compiled_objs.append(startup_o)

    # 2. Compile all C sources with target CPU & Thumb-2 flags
    for rel in c_sources:
        src_path = fw_root / rel
        obj_path = bm_obj_dir / f"{src_path.stem}.o"
        cres = _run_cmd(
            [arm_gcc, *c_flags, f"-I{inc_dir}", "-c", str(src_path), "-o", str(obj_path)],
            cwd=fw_root,
        )
        if cres["returncode"] != 0:
            compile_errors.append({"source": rel, "stderr": cres["stderr"].strip()})
            continue
        compiled_objs.append(obj_path)
        if objdump_bin:
            od_sym = _run_cmd([objdump_bin, "-t", str(obj_path)])
            undef = _parse_objdump_undefined_symbols(od_sym["stdout"])
            leaked = sorted(set(undef) & HOSTED_LIBC_FORBIDDEN)
            if leaked:
                libc_leaks.append({"source": rel, "forbidden_libc_symbols": leaked})

    if compile_errors or libc_leaks:
        return {
            "ok": False,
            "status": "error",
            "cpu": cpu,
            "family": spec["family"],
            "compile_errors": compile_errors,
            "libc_leaks": libc_leaks,
        }

    # 3. Link standalone bare-metal ELF
    elf_path = out_obj / "firmware.elf"
    bin_path = out_obj / "firmware.bin"
    hex_path = out_obj / "firmware.hex"
    map_path = out_obj / "firmware.map"

    link_cmd = [
        arm_gcc,
        f"-mcpu={cpu}",
        "-mthumb",
        "-T",
        str(linker_ld),
        "-nostdlib",
        "-Wl,--gc-sections",
        f"-Wl,-Map={map_path}",
        *[str(p) for p in compiled_objs],
        "-o",
        str(elf_path),
    ]
    lres = _run_cmd(link_cmd, cwd=fw_root)
    if lres["returncode"] != 0 or not elf_path.is_file():
        return {
            "ok": False,
            "status": "error",
            "cpu": cpu,
            "family": spec["family"],
            "link_stderr": lres["stderr"].strip(),
        }

    # 4. Emit raw binary (.bin) and Intel HEX (.hex) via arm-none-eabi-objcopy
    bin_ok = False
    hex_ok = False
    objcopy_stderr = ""
    if objcopy_bin:
        r_bin = _run_cmd([objcopy_bin, "-O", "binary", str(elf_path), str(bin_path)])
        r_hex = _run_cmd([objcopy_bin, "-O", "ihex", str(elf_path), str(hex_path)])
        bin_ok = r_bin["returncode"] == 0 and bin_path.is_file() and bin_path.stat().st_size > 0
        hex_ok = r_hex["returncode"] == 0 and hex_path.is_file() and hex_path.stat().st_size > 0
        objcopy_stderr = (r_bin["stderr"] + "\n" + r_hex["stderr"]).strip()

    # 5. Measure exact ELF section sizes & Flash/RAM percentages
    sections: dict[str, int] = {}
    text_b = rodata_b = data_b = bss_b = isr_b = manifest_b = 0
    if size_bin:
        sz_res = _run_cmd([size_bin, "-A", str(elf_path)])
        sz_parsed = _parse_size_sysv(sz_res["stdout"])
        sections = sz_parsed["sections"]
        text_b = sz_parsed["text_bytes"]
        rodata_b = sz_parsed["rodata_bytes"]
        data_b = sz_parsed["data_bytes"]
        bss_b = sz_parsed["bss_bytes"]
        isr_b = sections.get(".isr_vector", 0)
        manifest_b = sections.get(".aifw_manifest", 0)

    flash_used = isr_b + manifest_b + text_b + rodata_b + data_b
    ram_used = data_b + bss_b
    flash_cap = spec["flash_bytes"]
    ram_cap = spec["ram_bytes"]
    flash_pct = round(100.0 * flash_used / flash_cap, 3) if flash_cap else 0.0
    ram_pct = round(100.0 * ram_used / ram_cap, 3) if ram_cap else 0.0

    # 6. Verify immutable .aifw_manifest SHA256 payload inside firmware.bin
    bin_bytes = bin_path.read_bytes() if bin_ok else b""
    csha_bytes = contract["contract_sha256"].encode("ascii")
    dsha_bytes = contract["source_evidence"]["design_sha256"].encode("ascii")
    mpn_bytes = contract["mcu"]["mpn"].encode("ascii")
    magic_le = (0x41494657).to_bytes(4, "little")
    manifest_sha_verified = (
        manifest_b > 0
        and magic_le in bin_bytes
        and csha_bytes in bin_bytes
        and dsha_bytes in bin_bytes
        and mpn_bytes in bin_bytes
    )

    # 7. Confirm zero unresolved symbols in final ELF
    elf_undef: list[str] = []
    if objdump_bin:
        od_elf = _run_cmd([objdump_bin, "-t", str(elf_path)])
        elf_undef = _parse_objdump_undefined_symbols(od_elf["stdout"])

    ok = (
        elf_path.is_file()
        and bin_ok
        and hex_ok
        and manifest_sha_verified
        and len(libc_leaks) == 0
        and len(elf_undef) == 0
        and flash_used <= flash_cap
        and ram_used <= ram_cap
    )

    return {
        "ok": ok,
        "status": "ok" if ok else "error",
        "family": spec["family"],
        "cpu": cpu,
        "compiler": arm_gcc,
        "objcopy": objcopy_bin,
        "elf_path": str(elf_path),
        "bin_path": str(bin_path),
        "hex_path": str(hex_path),
        "elf_bytes": elf_path.stat().st_size if elf_path.is_file() else 0,
        "bin_bytes": len(bin_bytes),
        "hex_bytes": hex_path.stat().st_size if hex_ok else 0,
        "sections": sections,
        "footprint": {
            "isr_vector_bytes": isr_b,
            "manifest_bytes": manifest_b,
            "text_bytes": text_b,
            "rodata_bytes": rodata_b,
            "data_bytes": data_b,
            "bss_bytes": bss_b,
            "flash_bytes": flash_used,
            "ram_bytes": ram_used,
            "flash_capacity_bytes": flash_cap,
            "ram_capacity_bytes": ram_cap,
            "flash_pct": flash_pct,
            "ram_pct": ram_pct,
        },
        "manifest_sha_verified": manifest_sha_verified,
        "libc_leaks": libc_leaks,
        "elf_undefined_symbols": elf_undef,
        "link_elapsed_ms": lres["elapsed_ms"],
        "link_stderr": lres["stderr"].strip(),
        "objcopy_stderr": objcopy_stderr,
    }


def _validate_zephyr_overlay(
    contract: dict[str, Any],
    fw_root: Path,
    out_obj: Path,
    dtc_info: dict[str, Any],
) -> dict[str, Any]:
    """Validate firmware/zephyr/board.overlay syntax, SHA256 lock, and dtc plugin compilation."""
    ovl_path = fw_root / "zephyr" / "board.overlay"
    if not ovl_path.is_file():
        return {"ok": False, "exists": False, "error": "Missing zephyr/board.overlay"}

    text = ovl_path.read_text(encoding="utf-8")
    cleaned = _strip_c_comments_and_strings(text)
    balanced = cleaned.count("{") == cleaned.count("}") and cleaned.count("<") == cleaned.count(">")
    has_sha = contract["contract_sha256"] in text
    has_aliases = "aliases" in text

    dtc_compiled = False
    warning_count = 0
    dtbo_bytes = 0
    dtc_stderr = ""
    if dtc_info.get("status") == "installed" and dtc_info.get("path"):
        spec = cortex_m_target_spec(contract)
        soc_stub = f"""/dts-v1/;

/ {{
    #address-cells = <1>;
    #size-cells = <1>;

    leds: leds {{
        compatible = "gpio-leds";
    }};

    soc {{
        compatible = "simple-bus";
        #address-cells = <1>;
        #size-cells = <1>;
        ranges;

        gpioa: gpio@{spec["gpio_base"]:x} {{
            compatible = "st,stm32-gpio";
            reg = <0x{spec["gpio_base"]:x} 0x400>;
            gpio-controller;
            #gpio-cells = <2>;
        }};
        gpiob: gpio@{spec["gpio_base"] + 0x400:x} {{
            compatible = "st,stm32-gpio";
            reg = <0x{spec["gpio_base"] + 0x400:x} 0x400>;
            gpio-controller;
            #gpio-cells = <2>;
        }};
        gpioc: gpio@{spec["gpio_base"] + 0x800:x} {{
            compatible = "st,stm32-gpio";
            reg = <0x{spec["gpio_base"] + 0x800:x} 0x400>;
            gpio-controller;
            #gpio-cells = <2>;
        }};
        gpiod: gpio@{spec["gpio_base"] + 0xC00:x} {{
            compatible = "st,stm32-gpio";
            reg = <0x{spec["gpio_base"] + 0xC00:x} 0x400>;
            gpio-controller;
            #gpio-cells = <2>;
        }};
        gpiof: gpio@{spec["gpio_base"] + 0x1400:x} {{
            compatible = "st,stm32-gpio";
            reg = <0x{spec["gpio_base"] + 0x1400:x} 0x400>;
            gpio-controller;
            #gpio-cells = <2>;
        }};
        spi1: spi@{spec["spi1_base"]:x} {{
            compatible = "st,stm32-spi";
            reg = <0x{spec["spi1_base"]:x} 0x400>;
            #address-cells = <1>;
            #size-cells = <0>;
            status = "disabled";
        }};
        fdcan1: can@{spec["fdcan1_base"]:x} {{
            compatible = "st,stm32-fdcan";
            reg = <0x{spec["fdcan1_base"]:x} 0x400>;
            status = "disabled";
        }};
        can1: can@{spec["fdcan1_base"] + 0x400:x} {{
            compatible = "st,stm32-bxcan";
            reg = <0x{spec["fdcan1_base"] + 0x400:x} 0x400>;
            status = "disabled";
        }};
        usart1: serial@{spec["usart1_base"]:x} {{
            compatible = "st,stm32-usart";
            reg = <0x{spec["usart1_base"]:x} 0x400>;
            status = "disabled";
        }};
        iwdg: watchdog@{spec["iwdg_base"]:x} {{
            compatible = "st,stm32-watchdog";
            reg = <0x{spec["iwdg_base"]:x} 0x400>;
            status = "disabled";
        }};
    }};
}};

"""
        tmp_ovl = out_obj / "zephyr_board_merged.dts"
        dtbo_out = out_obj / "zephyr_board.dtb"
        tmp_ovl.write_text(soc_stub + text, encoding="utf-8")
        dres = _run_cmd(
            [dtc_info["path"], "-I", "dts", "-O", "dtb", "-o", str(dtbo_out), str(tmp_ovl)]
        )
        dtc_stderr = dres["stderr"].strip()
        warnings = [
            ln.strip()
            for ln in dtc_stderr.splitlines()
            if "Warning (" in ln or re.search(r"\bWarning\b", ln)
        ]
        warning_count = len(warnings)
        dtc_compiled = dres["returncode"] == 0 and dtbo_out.is_file()
        dtbo_bytes = dtbo_out.stat().st_size if dtc_compiled else 0

    dtc_ok = (dtc_compiled and warning_count == 0) if dtc_info.get("status") == "installed" else True
    ok = balanced and has_sha and has_aliases and dtc_ok
    return {
        "ok": ok,
        "exists": True,
        "path": str(ovl_path),
        "bytes": ovl_path.stat().st_size,
        "balanced_delimiters": balanced,
        "contract_sha_locked": has_sha,
        "dtc_compiled": dtc_compiled,
        "dtbo_bytes": dtbo_bytes,
        "warning_count": warning_count,
        "stderr": dtc_stderr,
    }


def _validate_openocd_cfg(contract: dict[str, Any], fw_root: Path) -> dict[str, Any]:
    """Validate firmware/flash/flash_openocd.cfg SWD 1x4 pinout, target cfg, and flash/verify cmds."""
    cfg_path = fw_root / "flash" / "flash_openocd.cfg"
    if not cfg_path.is_file():
        return {"ok": False, "exists": False, "error": "Missing flash/flash_openocd.cfg"}

    text = cfg_path.read_text(encoding="utf-8")
    spec = cortex_m_target_spec(contract)
    checks = {
        "contract_sha_locked": contract["contract_sha256"] in text,
        "swd_1x4_documented": all(tok in text for tok in ("Pin 1: VREF", "Pin 2: GND", "Pin 3: SWDIO", "Pin 4: SWCLK")),
        "target_cfg_present": spec["openocd_target"] in text,
        "flash_write_cmd": "flash write_image erase" in text,
        "verify_image_cmd": "verify_image" in text,
    }
    return {
        "ok": all(checks.values()),
        "exists": True,
        "path": str(cfg_path),
        "bytes": cfg_path.stat().st_size,
        "target_cfg": spec["openocd_target"],
        "checks": checks,
    }


def compile_and_measure(
    contract: dict[str, Any],
    firmware_dir: str | Path,
    obj_dir: str | Path,
    toolchains: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """Compile freestanding firmware .o files (host + target cross-cc), compile .dtb, and build VHIL binary."""
    fw_root = Path(firmware_dir).resolve()
    out_obj = Path(obj_dir).resolve()
    out_obj.mkdir(parents=True, exist_ok=True)

    gcc = toolchains["gcc"]["path"]
    size_bin = toolchains["size"]["path"]
    objdump_bin = toolchains["objdump"]["path"]

    if not gcc:
        return {
            "ok": False,
            "error": "Host gcc compiler not installed",
            "freestanding_objects": [],
        }

    core_sources = [
        "src/power_seq.c",
        "src/thermal_fan.c",
        "src/peripherals.c",
        "src/main.c",
    ]
    freestanding_flags = ["-std=c11", "-ffreestanding", "-Wall", "-Wextra", "-Werror", "-O2"]
    inc_dir = fw_root / "include"
    vhil_dir = fw_root / "vhil"

    compile_ok, obj_reports, obj_paths, totals, libc_leaks = _compile_freestanding_objects(
        cc_bin=gcc,
        size_bin=size_bin,
        objdump_bin=objdump_bin,
        fw_root=fw_root,
        inc_dir=inc_dir,
        out_obj=out_obj,
        core_sources=core_sources,
        cflags=freestanding_flags,
    )

    # Link the exact freestanding .o files with VHIL HAL + runner into native testbench
    exe_ext = ".exe" if os.name == "nt" else ""
    vhil_exe = out_obj / f"vhil_testbench{exe_ext}"
    vhil_build: dict[str, Any] = {"compiled": False, "binary": str(vhil_exe)}
    if compile_ok and obj_paths:
        link_cmd = [
            gcc,
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            f"-I{inc_dir}",
            f"-I{vhil_dir}",
            *[str(p) for p in obj_paths],
            str(vhil_dir / "vhil_hal.c"),
            str(vhil_dir / "vhil_runner.c"),
            "-o",
            str(vhil_exe),
        ]
        lres = _run_cmd(link_cmd, cwd=fw_root)
        vhil_build = {
            "compiled": lres["returncode"] == 0,
            "binary": str(vhil_exe),
            "elapsed_ms": lres["elapsed_ms"],
            "stderr": lres["stderr"].strip(),
        }
        if lres["returncode"] != 0:
            compile_ok = False

    # Real target cross-compilation across all 4 core sources when installed
    rec_cross = contract["mcu"]["arch_hint"].get("recommended_cross_cc")
    target_arch = contract["mcu"]["arch_hint"]["arch"]
    cross_installed = bool(rec_cross and toolchains.get(rec_cross, {}).get("status") == "installed")
    if cross_installed and rec_cross:
        cross_cc = toolchains[rec_cross]["path"]
        cross_prefix = re.sub(r"-gcc$", "", rec_cross)
        cross_size = _find_sibling_tool(cross_cc, f"{cross_prefix}-size")
        cross_objdump = _find_sibling_tool(cross_cc, f"{cross_prefix}-objdump")
        cross_dir = out_obj / cross_prefix
        cross_ok, cross_objs, _cross_paths, cross_totals, cross_leaks = _compile_freestanding_objects(
            cc_bin=cross_cc,
            size_bin=cross_size,
            objdump_bin=cross_objdump,
            fw_root=fw_root,
            inc_dir=inc_dir,
            out_obj=cross_dir,
            core_sources=core_sources,
            cflags=freestanding_flags,
        )
        cross_passed = cross_ok and len(cross_leaks) == 0
        cross_status: dict[str, Any] = {
            "compiler": rec_cross,
            "compiler_path": cross_cc,
            "size_tool": cross_size,
            "objdump_tool": cross_objdump,
            "target_arch": target_arch,
            "compiler_flags": list(freestanding_flags),
            "status": "ok" if cross_passed else "error",
            "compiled": cross_passed,
            "objects": cross_objs,
            "totals": cross_totals,
            "libc_leaks": cross_leaks,
        }
    else:
        cross_status = {
            "compiler": rec_cross or "none_applicable",
            "target_arch": target_arch,
            "status": "not_installed",
            "compiled": False,
            "note": (
                f"Target cross-compiler '{rec_cross}' is not_installed on this host; "
                "host gcc -ffreestanding object compilation and native VHIL were executed instead. "
                "No target-architecture binary was fabricated."
            ),
        }

    # Real dtc binary Device Tree compilation when installed
    dtc_info = toolchains.get("dtc", {})
    dtc_installed = dtc_info.get("status") == "installed"
    if dtc_installed:
        dts_list = sorted((fw_root / "dts").glob("*.dts"))
        dtb_out = out_obj / "board.dtb"
        if dts_list:
            dres = _run_cmd(
                [dtc_info["path"], "-I", "dts", "-O", "dtb", "-o", str(dtb_out), str(dts_list[0])]
            )
            stderr_text = dres["stderr"].strip()
            warnings = [
                ln.strip()
                for ln in stderr_text.splitlines()
                if "Warning (" in ln or re.search(r"\bWarning\b", ln)
            ]
            dtb_ok = dres["returncode"] == 0 and dtb_out.is_file()
            dtb_bytes = dtb_out.stat().st_size if dtb_ok else 0
            dtc_status: dict[str, Any] = {
                "tool": "dtc",
                "tool_status": "installed",
                "status": "ok" if dtb_ok else "error",
                "source": dts_list[0].relative_to(fw_root).as_posix(),
                "dtb_path": str(dtb_out),
                "compiled": dtb_ok,
                "dtb_bytes": dtb_bytes,
                "elapsed_ms": dres["elapsed_ms"],
                "warning_count": len(warnings),
                "warnings": warnings,
                "stderr": stderr_text,
            }
        else:
            dtc_status = {
                "tool": "dtc",
                "tool_status": "installed",
                "status": "error",
                "compiled": False,
                "dtb_bytes": 0,
                "warning_count": 0,
                "warnings": [],
                "stderr": "No .dts file",
            }
    else:
        dtc_status = {
            "tool": "dtc",
            "tool_status": "not_installed",
            "status": "not_installed",
            "compiled": False,
            "dtb_bytes": 0,
            "warning_count": 0,
            "warnings": [],
            "note": "dtc is not_installed; DTS syntax, delimiters, hash lock, and pin bindings were statically audited.",
        }

    qemu_tool = (
        "qemu-system-aarch64"
        if target_arch == "aarch64"
        else "qemu-system-arm"
    )
    qemu_installed = toolchains.get(qemu_tool, {}).get("status") == "installed"
    qemu_status: dict[str, Any] = {
        "emulator": qemu_tool,
        "status": "installed" if qemu_installed else "not_installed",
        "executed": False,
        "note": (
            f"{qemu_tool} is not_installed; register/bus-level C VHIL closed-loop testbench executed instead."
            if not qemu_installed
            else "Available on host"
        ),
    }

    # Cortex-M bare-metal link (.elf/.bin/.hex), Zephyr overlay, OpenOCD cfg & real QEMU ARM SIL
    is_cm = is_cortex_m_contract(contract)
    baremetal_image: dict[str, Any] | None = None
    zephyr_overlay: dict[str, Any] | None = None
    openocd_cfg: dict[str, Any] | None = None
    qemu_arm_sil: dict[str, Any] | None = None

    if is_cm:
        zephyr_overlay = _validate_zephyr_overlay(contract, fw_root, out_obj, dtc_info)
        openocd_cfg = _validate_openocd_cfg(contract, fw_root)

        arm_gcc_info = toolchains.get("arm-none-eabi-gcc", {})
        if arm_gcc_info.get("status") == "installed" and arm_gcc_info.get("path"):
            arm_cc = arm_gcc_info["path"]
            arm_size = _find_sibling_tool(arm_cc, "arm-none-eabi-size")
            arm_objdump = _find_sibling_tool(arm_cc, "arm-none-eabi-objdump")
            baremetal_image = _build_cortex_m_baremetal_image(
                contract=contract,
                fw_root=fw_root,
                out_obj=out_obj,
                arm_gcc=arm_cc,
                size_bin=arm_size,
                objdump_bin=arm_objdump,
            )
            if qemu_installed and toolchains["qemu-system-arm"].get("path"):
                qemu_arm_sil = run_qemu_arm_sil(
                    contract=contract,
                    fw_root=fw_root,
                    obj_dir=out_obj,
                    arm_gcc=arm_cc,
                    qemu_arm=toolchains["qemu-system-arm"]["path"],
                    timeout_s=10,
                )
                qemu_status = {
                    "emulator": "qemu-system-arm",
                    "status": "installed",
                    "executed": bool(qemu_arm_sil.get("executed")),
                    "ok": bool(qemu_arm_sil.get("ok")),
                    "machine": qemu_arm_sil.get("machine"),
                    "exit_code": qemu_arm_sil.get("exit_code"),
                    "run_elapsed_ms": qemu_arm_sil.get("run_elapsed_ms"),
                }
            else:
                qemu_arm_sil = {
                    "ok": False,
                    "executed": False,
                    "status": "not_installed",
                    "note": "qemu-system-arm is not_installed on this host",
                }
        else:
            baremetal_image = {
                "ok": False,
                "status": "not_installed",
                "note": "arm-none-eabi-gcc is not_installed on this host",
            }
            qemu_arm_sil = {
                "ok": False,
                "executed": False,
                "status": "not_installed",
                "note": "arm-none-eabi-gcc is not_installed on this host",
            }

    cm_gates_ok = True
    if is_cm:
        cm_gates_ok = bool(zephyr_overlay and zephyr_overlay["ok"]) and bool(
            openocd_cfg and openocd_cfg["ok"]
        )
        if toolchains.get("arm-none-eabi-gcc", {}).get("status") == "installed":
            cm_gates_ok = cm_gates_ok and bool(baremetal_image and baremetal_image["ok"])
            if qemu_installed:
                cm_gates_ok = cm_gates_ok and bool(qemu_arm_sil and qemu_arm_sil["ok"])

    build_ok = (
        compile_ok
        and vhil_build.get("compiled", False)
        and len(libc_leaks) == 0
        and (cross_status["compiled"] if cross_installed else True)
        and (dtc_status["compiled"] if dtc_installed else True)
        and cm_gates_ok
    )

    result: dict[str, Any] = {
        "ok": build_ok,
        "compiler_flags": freestanding_flags,
        "freestanding_objects": obj_reports,
        "freestanding_totals": totals,
        "freestanding_libc_leaks": libc_leaks,
        "vhil_build": vhil_build,
        "target_cross_build": cross_status,
        "dtb_build": dtc_status,
        "dts_binary_compile": dtc_status,
        "qemu_emulation": qemu_status,
    }
    if is_cm:
        result["baremetal_image"] = baremetal_image
        result["zephyr_overlay"] = zephyr_overlay
        result["openocd_cfg"] = openocd_cfg
        result["qemu_arm_sil"] = qemu_arm_sil
    return result


def run_vhil_testbench(vhil_exe: str | Path) -> dict[str, Any]:
    """Execute the compiled VHIL binary and parse its structured JSON report."""
    exe = Path(vhil_exe).resolve()
    if not exe.is_file():
        return {"ok": False, "error": f"VHIL binary not found: {exe}"}

    res = _run_cmd([str(exe)], cwd=exe.parent, timeout=30)
    try:
        payload = json.loads(res["stdout"])
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "returncode": res["returncode"],
            "error": f"Failed to parse VHIL JSON output: {exc}",
            "raw_stdout": res["stdout"],
            "stderr": res["stderr"],
        }

    return {
        "ok": res["returncode"] == 0 and bool(payload.get("all_passed")),
        "returncode": res["returncode"],
        "elapsed_ms": res["elapsed_ms"],
        "passed_scenarios": payload.get("passed_scenarios", 0),
        "total_scenarios": payload.get("total_scenarios", 0),
        "scenarios": payload.get("scenarios", []),
    }


def validate_firmware(
    contract_path: str | Path,
    firmware_dir: str | Path,
    report_path: str | Path | None = None,
    obj_dir: str | Path | None = None,
    run_vhil: bool = True,
) -> dict[str, Any]:
    """Run full verification loop: static pin audit -> real gcc/size/objdump -> VHIL closed loop."""
    c_path = Path(contract_path).resolve()
    fw_root = Path(firmware_dir).resolve()
    contract = json.loads(c_path.read_text(encoding="utf-8"))
    toolchains = probe_toolchains()

    audit = audit_firmware(contract, fw_root)

    if not audit["ok"]:
        report: dict[str, Any] = {
            "schema": REPORT_SCHEMA,
            "board_name": contract.get("board_name"),
            "mcu_mpn": contract.get("mcu", {}).get("mpn"),
            "contract_sha256": contract.get("contract_sha256"),
            "overall_pass": False,
            "blocked_by_static_audit": True,
            "toolchains": toolchains,
            "static_audit": audit,
            "build": {"ok": False, "skipped": True, "reason": "Blocked by static pin/hash audit"},
            "vhil": {"ok": False, "skipped": True, "reason": "Blocked by static pin/hash audit"},
        }
    else:
        build_out = Path(obj_dir).resolve() if obj_dir else (fw_root.parent / "obj")
        build = compile_and_measure(contract, fw_root, build_out, toolchains)
        if run_vhil and build["ok"]:
            vhil = run_vhil_testbench(build["vhil_build"]["binary"])
        elif not run_vhil:
            vhil = {"ok": True, "skipped": True, "reason": "run_vhil=False"}
        else:
            vhil = {"ok": False, "skipped": True, "reason": "Compilation failed"}

        report = {
            "schema": REPORT_SCHEMA,
            "board_name": contract.get("board_name"),
            "mcu_mpn": contract.get("mcu", {}).get("mpn"),
            "contract_sha256": contract.get("contract_sha256"),
            "overall_pass": bool(audit["ok"] and build["ok"] and vhil["ok"]),
            "blocked_by_static_audit": False,
            "toolchains": toolchains,
            "static_audit": audit,
            "build": build,
            "vhil": vhil,
        }
        if "qemu_arm_sil" in build:
            report["qemu_arm_sil"] = build["qemu_arm_sil"]

    if report_path is not None:
        rpath = Path(report_path)
        rpath.parent.mkdir(parents=True, exist_ok=True)
        rpath.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return report
