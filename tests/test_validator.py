"""Positive & negative validation tests: real GCC/size/objdump/VHIL + tamper rejection."""

from __future__ import annotations

import json
import re
import shutil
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

    # Dynamic honest reporting of cross-compilers / QEMU / dtc
    for tool_name in (
        "arm-none-eabi-gcc",
        "aarch64-none-elf-gcc",
        "qemu-system-arm",
        "qemu-system-aarch64",
        "dtc",
    ):
        expected_status = "installed" if shutil.which(tool_name) else "not_installed"
        assert rep["toolchains"][tool_name]["status"] == expected_status

    cross = build["target_cross_build"]
    assert cross["compiler"] == "aarch64-none-elf-gcc"
    assert cross["target_arch"] == "aarch64"
    if shutil.which("aarch64-none-elf-gcc"):
        assert cross["status"] == "ok"
        assert cross["compiled"] is True
        assert len(cross["objects"]) == 4
        assert all(obj["compiled"] and obj["stderr"] == "" for obj in cross["objects"])
        assert cross["totals"]["text_bytes"] > 0
        assert cross["totals"]["flash_bytes"] > 0
        assert cross["libc_leaks"] == []
    else:
        assert cross["status"] == "not_installed"
        assert cross["compiled"] is False

    dtb = build["dtb_build"]
    dts_text = (fw_dir / "dts" / "raspberry-pi-5-8l.dts").read_text(encoding="utf-8")
    for token in (
        "hdmi0: hdmi@7ef00700",
        "hdmi1: hdmi@7ef05700",
        "dsi0: dsi@7d518000",
        "csi0: csi@7d51a000",
    ):
        assert token in dts_text
    assert "baremetal_image" not in build
    assert "qemu_arm_sil" not in build
    if shutil.which("dtc"):
        assert dtb["tool_status"] == "installed"
        assert dtb["status"] == "ok"
        assert dtb["compiled"] is True
        assert dtb["dtb_bytes"] == 7514
        assert dtb["warning_count"] == 0
        assert dtb["stderr"] == ""
    else:
        assert dtb["status"] == "not_installed"
        assert dtb["compiled"] is False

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
    cross = rep["build"]["target_cross_build"]
    assert cross["compiler"] == "arm-none-eabi-gcc"
    if shutil.which("arm-none-eabi-gcc"):
        assert rep["toolchains"]["arm-none-eabi-gcc"]["status"] == "installed"
        assert cross["status"] == "ok"
        assert cross["compiled"] is True
        assert len(cross["objects"]) == 4
        assert all(obj["compiled"] and obj["stderr"] == "" for obj in cross["objects"])
        assert cross["totals"]["text_bytes"] > 0
        assert cross["totals"]["flash_bytes"] > 0
        assert cross["libc_leaks"] == []
    else:
        assert rep["toolchains"]["arm-none-eabi-gcc"]["status"] == "not_installed"
        assert cross["status"] == "not_installed"
        assert cross["compiled"] is False

    dtb = rep["build"]["dtb_build"]
    if shutil.which("dtc"):
        assert dtb["tool_status"] == "installed"
        assert dtb["status"] == "ok"
        assert dtb["compiled"] is True
        assert dtb["dtb_bytes"] > 0
        assert dtb["warning_count"] == 0
        assert dtb["stderr"] == ""
    else:
        assert dtb["status"] == "not_installed"
        assert dtb["compiled"] is False

    # Cortex-M bare-metal image (.elf/.bin/.hex + .aifw_manifest), Zephyr overlay, OpenOCD & QEMU ARM SIL
    ovl = rep["build"]["zephyr_overlay"]
    assert ovl["ok"] is True
    assert ovl["contract_sha_locked"] is True
    if shutil.which("dtc"):
        assert ovl["dtc_compiled"] is True
        assert ovl["warning_count"] == 0
        assert ovl["dtbo_bytes"] > 0

    ocd = rep["build"]["openocd_cfg"]
    assert ocd["ok"] is True
    assert ocd["target_cfg"] == "target/stm32g4x.cfg"

    bm = rep["build"]["baremetal_image"]
    if shutil.which("arm-none-eabi-gcc"):
        assert bm["ok"] is True
        assert bm["elf_bytes"] > 0
        assert bm["bin_bytes"] > 0
        assert bm["hex_bytes"] > 0
        assert Path(bm["elf_path"]).is_file()
        assert Path(bm["bin_path"]).is_file()
        assert Path(bm["hex_path"]).is_file()
        assert bm["manifest_sha_verified"] is True
        assert c["contract_sha256"].encode("ascii") in Path(bm["bin_path"]).read_bytes()
        assert bm["footprint"]["manifest_bytes"] > 0
        assert 0.0 < bm["footprint"]["flash_pct"] < 100.0
        assert 0.0 <= bm["footprint"]["ram_pct"] < 100.0
        assert bm["libc_leaks"] == []
        assert bm["elf_undefined_symbols"] == []
    else:
        assert bm["status"] == "not_installed"

    sil = rep["build"]["qemu_arm_sil"]
    if shutil.which("arm-none-eabi-gcc") and shutil.which("qemu-system-arm"):
        assert sil["ok"] is True
        assert sil["executed"] is True
        assert sil["exit_code"] == 0
        assert sil["machine"] == "lm3s6965evb"
        tel = sil["telemetry"]
        assert tel["contract_sha256"] == c["contract_sha256"]
        assert tel["design_sha256"] == c["source_evidence"]["design_sha256"]
        assert tel["boot_ok"] is True
        assert tel["eeprom_ok"] is True
        assert tel["eeprom_jedec_id"] == "0x00EF4018"
        assert tel["factory_self_test"] == "PASS"
        assert tel["watchdog_armed"] is True
    else:
        assert sil["executed"] is False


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


def test_negative_tampered_display_camera_dts_is_blocked(tmp_path: Path) -> None:
    cfile, fw_dir = _setup_rpi5(tmp_path)
    dts_path = fw_dir / "dts" / "raspberry-pi-5-8l.dts"
    dts = dts_path.read_text(encoding="utf-8")
    # 1. Swap a valid pin onto hdmi0 (pin 246 -> 41, which IS a valid MCU pin FAN_PWM)
    tampered = dts.replace("aifw,pins = <243 244 245 246>;", "aifw,pins = <243 244 245 41>;", 1)
    # 2. Tamper dsi0 part-ref to a hallucinated connector
    tampered = tampered.replace('aifw,part-ref = "J_DSI1";', 'aifw,part-ref = "J_FAKE_DSI";', 1)
    # 3. Fabricate full 4-lane coverage on hdmi1
    tampered = tampered.replace(
        'aifw,signal-coverage = "partial_tmds_2lane";',
        'aifw,signal-coverage = "full_tmds_4lane";',
        1,
    )
    assert tampered != dts
    dts_path.write_text(tampered, encoding="utf-8")

    audit = audit_firmware(cfile, fw_dir)
    assert audit["ok"] is False
    codes = {v["code"] for v in audit["violations"]}
    assert "dts_bus_pin_mismatch" in codes
    assert "dts_hallucinated_part_ref" in codes
    assert "dts_part_ref_mismatch" in codes
    assert "dts_signal_coverage_mismatch" in codes
