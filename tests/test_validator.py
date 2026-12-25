"""Positive & negative validation tests: real GCC/size/objdump/VHIL + tamper rejection."""

from __future__ import annotations

import json
import re
from pathlib import Path

from aifw.codegen import generate_firmware
from aifw.contract import extract_contract
from aifw.validator import audit_firmware, validate_firmware

RPI5_DIR = Path(r"E:\Project\AI-EDA\build\raspberry-pi-5-8L")
STM32_DIR = Path(r"E:\Project\AI-EDA\build\stm32-industrial-can-rs485-usbc-4L")


def _setup_rpi5(tmp_path: Path) -> tuple[Path, Path]:
    cfile = tmp_path / "hardware_contract.json"
    fw_dir = tmp_path / "firmware"
    c = extract_contract(
        RPI5_DIR / "design.json",
        schematic_path=RPI5_DIR / "schematic.json",
        output_path=cfile,
    )
    generate_firmware(c, fw_dir)
    return cfile, fw_dir


def test_rpi5_end_to_end_validation_and_vhil(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    rfile = tmp_path / "validation_report.json"

    rep = validate_firmware(cfile, fw_dir, report_path=rfile, obj_dir=tmp_path / "obj")
    assert rfile.is_file()
    assert rep["overall_pass"] is True
    assert rep["blocked_by_static_audit"] is False
    assert rep["static_audit"]["ok"] is True
    assert rep["static_audit"]["violation_count"] == 0

    # Real freestanding GCC + size + objdump
    build = rep["build"]
    assert build["ok"] is True
    assert len(build["freestanding_objects"]) == 4
    assert all(obj["compiled"] for obj in build["freestanding_objects"])
    assert build["freestanding_totals"]["text_bytes"] > 0
    assert build["freestanding_totals"]["flash_bytes"] > 0
    assert build["freestanding_libc_leaks"] == []

    # Verify objdump captured real HAL undefined symbols (zero libc)
    periph_obj = next(o for o in build["freestanding_objects"] if o["object"] == "peripherals.o")
    assert "hal_spi_transfer" in periph_obj["undefined_symbols"]
    assert "hal_i2c_transfer" in periph_obj["undefined_symbols"]
    assert "hal_mdio_read" in periph_obj["undefined_symbols"]
    assert "printf" not in periph_obj["undefined_symbols"]

    # Honest reporting of missing cross-compilers / QEMU / dtc
    assert rep["toolchains"]["arm-none-eabi-gcc"]["status"] == "not_installed"
    assert rep["toolchains"]["aarch64-none-elf-gcc"]["status"] == "not_installed"
    assert rep["toolchains"]["qemu-system-arm"]["status"] == "not_installed"
    assert build["target_cross_build"]["status"] == "not_installed"
    assert build["target_cross_build"]["compiled"] is False

    # All 8 VHIL scenarios passed (including SKU B passive CNC armor dual-profile test)
    vhil = rep["vhil"]
    assert vhil["ok"] is True
    assert vhil["passed_scenarios"] == 8
    assert vhil["total_scenarios"] == 8
    by_name = {s["name"]: s for s in vhil["scenarios"]}
    assert by_name["boot_power_sequence"]["passed"] is True
    assert by_name["peripheral_id_readback"]["eeprom_jedec_id"] == "0xEF4018"
    assert by_name["peripheral_id_readback"]["eth_phy_id1"] == "0x2000"
    assert by_name["peripheral_id_readback"]["rtc_ram_rw_ok"] is True
    assert by_name["thermal_fan_step_response"]["pwm_freq_hz"] == 25000
    assert by_name["fan_stall_fault_injection"]["fan_fault"] == "STALL_LATCHED"
    assert by_name["brownout_fault_injection"]["fault"] == "1V1_BROWNOUT"
    assert by_name["power_button_long_press_shutdown"]["final_state"] == "SHUTDOWN_DONE"
    assert by_name["startup_3v3_timeout_fault_injection"]["en_1v8_never_asserted"] is True
    assert by_name["passive_armor_no_fan_no_false_stall"]["passed"] is True
    assert by_name["passive_armor_no_fan_no_false_stall"]["profile"] == "PASSIVE_ARMOR"
    assert by_name["passive_armor_no_fan_no_false_stall"]["fan_fault"] == "NONE"
    assert by_name["passive_armor_no_fan_no_false_stall"]["soft_throttle_at_76c"] is True
    assert by_name["passive_armor_no_fan_no_false_stall"]["critical_at_86c"] is True


def test_stm32_secondary_board_compiles_and_passes_vhil(tmp_path: Path) -> None:
    cfile = tmp_path / "stm32_contract.json"
    fw_dir = tmp_path / "stm32_fw"
    c = extract_contract(STM32_DIR / "design.json", output_path=cfile)
    generate_firmware(c, fw_dir)
    rep = validate_firmware(cfile, fw_dir, obj_dir=tmp_path / "obj")
    assert rep["overall_pass"] is True
    assert rep["static_audit"]["ok"] is True
    assert rep["build"]["ok"] is True
    assert rep["vhil"]["ok"] is True
    assert rep["build"]["target_cross_build"]["compiler"] == "arm-none-eabi-gcc"
    assert rep["build"]["target_cross_build"]["status"] == "not_installed"


# ==================== NEGATIVE / TAMPER INTERCEPTION TESTS ====================


def test_negative_tampered_pin_in_board_contract_h_is_blocked(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    hdr_path = fw_dir / "include" / "board_contract.h"
    hdr = hdr_path.read_text(encoding="utf-8")
    # Deliberately tamper FAN_PWM pin 41 -> 42
    tampered_hdr = re.sub(
        r"(#define\s+BOARD_PIN_FAN_PWM\s+)41U", r"\g<1>42U", hdr, count=1
    )
    assert tampered_hdr != hdr
    hdr_path.write_text(tampered_hdr, encoding="utf-8")

    rep = validate_firmware(cfile, fw_dir, obj_dir=tmp_path / "obj")
    assert rep["overall_pass"] is False
    assert rep["blocked_by_static_audit"] is True
    codes = {v["code"] for v in rep["static_audit"]["violations"]}
    assert "tampered_pin_number" in codes
    assert rep["build"]["skipped"] is True


def test_negative_tampered_contract_hash_in_header_is_blocked(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    hdr_path = fw_dir / "include" / "board_contract.h"
    hdr = hdr_path.read_text(encoding="utf-8")
    # Flip contract SHA256 hash
    tampered_hdr = re.sub(
        r'(#define\s+BOARD_CONTRACT_SHA256\s+")[0-9a-f]{64}(")',
        r'\g<1>' + ("deadbeef" * 8) + r'\g<2>',
        hdr,
        count=1,
    )
    assert tampered_hdr != hdr
    hdr_path.write_text(tampered_hdr, encoding="utf-8")

    rep = validate_firmware(cfile, fw_dir, obj_dir=tmp_path / "obj")
    assert rep["overall_pass"] is False
    assert rep["blocked_by_static_audit"] is True
    codes = {v["code"] for v in rep["static_audit"]["violations"]}
    assert "stale_or_tampered_contract_hash" in codes


def test_negative_hardcoded_bare_pin_in_c_source_is_blocked(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    src_path = fw_dir / "src" / "thermal_fan.c"
    src = src_path.read_text(encoding="utf-8")
    # Inject AI-hallucinated bare pin macro + bare HAL call + raw compound literal
    injected = (
        "\n#define HALLUCINATED_FAN_PIN 99U\n"
        "static void bad_ai_patch(void) {\n"
        "    hal_gpio_write(41, true);\n"
        "    hal_gpio_write((board_pin_t){99}, false);\n"
        "}\n"
    )
    src_path.write_text(src + injected, encoding="utf-8")

    audit = audit_firmware(cfile, fw_dir)
    assert audit["ok"] is False
    codes = {v["code"] for v in audit["violations"]}
    assert "hardcoded_pin_macro" in codes
    assert "hardcoded_hal_pin_call" in codes
    assert "hardcoded_pin_literal" in codes


def test_negative_hallucinated_pin_symbol_in_c_source_is_blocked(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    src_path = fw_dir / "src" / "power_seq.c"
    src = src_path.read_text(encoding="utf-8")
    src_path.write_text(
        src + "\nstatic void fake_use(void) { hal_gpio_write(BOARD_SIG_FAKE_RAIL, true); }\n",
        encoding="utf-8",
    )

    audit = audit_firmware(cfile, fw_dir)
    assert audit["ok"] is False
    codes = {v["code"] for v in audit["violations"]}
    assert "hallucinated_pin_symbol" in codes


def test_negative_tampered_dts_pin_and_hash_is_blocked(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    dts_path = fw_dir / "dts" / "raspberry-pi-5-8l.dts"
    dts = dts_path.read_text(encoding="utf-8")
    # Tamper both aifw,pwm-pin (41 -> 99) and contract hash
    tampered = dts.replace("aifw,pwm-pin = <41>;", "aifw,pwm-pin = <99>;")
    tampered = re.sub(
        r'(aifw,contract-sha256\s*=\s*")[0-9a-f]{64}(")',
        r'\g<1>' + ("0" * 64) + r'\g<2>',
        tampered,
        count=1,
    )
    dts_path.write_text(tampered, encoding="utf-8")

    rep = validate_firmware(cfile, fw_dir, obj_dir=tmp_path / "obj")
    assert rep["overall_pass"] is False
    assert rep["blocked_by_static_audit"] is True
    codes = {v["code"] for v in rep["static_audit"]["violations"]}
    assert "stale_or_tampered_dts_hash" in codes
    assert "dts_hallucinated_pin" in codes
    assert "dts_pin_mismatch" in codes


def test_negative_tampered_contract_json_is_blocked(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    c = json.loads(cfile.read_text(encoding="utf-8"))
    # Mutate contract JSON directly without recomputing SHA256
    c["board_name"] = "tampered-board"
    cfile.write_text(json.dumps(c), encoding="utf-8")

    audit = audit_firmware(cfile, fw_dir)
    assert audit["ok"] is False
    codes = {v["code"] for v in audit["violations"]}
    assert "contract_json_tampered" in codes
