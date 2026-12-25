"""Tests for contract-locked firmware & Device Tree Source (.dts) generation."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from aifw.codegen import generate_firmware
from aifw.contract import extract_contract

RPI5_DIR = Path(r"E:\Project\AI-EDA\build\raspberry-pi-5-8L")


def test_generate_rpi5_firmware_and_dts(tmp_path: Path) -> None:
    contract_file = tmp_path / "hardware_contract.json"
    c = extract_contract(
        RPI5_DIR / "design.json",
        schematic_path=RPI5_DIR / "schematic.json",
        output_path=contract_file,
    )
    fw_dir = tmp_path / "firmware"
    manifest = generate_firmware(contract_file, fw_dir)

    assert manifest["contract_sha256"] == c["contract_sha256"]
    expected_files = [
        "include/board_contract.h",
        "include/board_hal.h",
        "include/power_seq.h",
        "include/thermal_fan.h",
        "include/peripherals.h",
        "include/board_firmware.h",
        "src/power_seq.c",
        "src/thermal_fan.c",
        "src/peripherals.c",
        "src/main.c",
        "dts/raspberry-pi-5-8l.dts",
        "vhil/vhil_hal.h",
        "vhil/vhil_hal.c",
        "vhil/vhil_runner.c",
        "CMakeLists.txt",
        "firmware_manifest.json",
    ]
    for rel in expected_files:
        assert (fw_dir / rel).is_file(), f"Missing generated file {rel}"

    hdr = (fw_dir / "include" / "board_contract.h").read_text(encoding="utf-8")
    assert f'#define BOARD_CONTRACT_SHA256      "{c["contract_sha256"]}"' in hdr
    assert "#define BOARD_PIN_FAN_PWM" in hdr and "41U" in hdr
    assert "#define BOARD_PIN_FAN_TACH" in hdr and "43U" in hdr
    assert "#define BOARD_PIN_PG_3V3" in hdr and "212U" in hdr
    assert "#define BOARD_PIN_EN_1V8" in hdr and "214U" in hdr
    assert "#define BOARD_PIN_PG_1V1" in hdr and "216U" in hdr
    assert "#define BOARD_CLK_CLK_54M_HZ" in hdr and "54000000UL" in hdr
    assert "#define BOARD_CLK_ETH_CLK50_HZ" in hdr and "50000000UL" in hdr
    assert "#define BOARD_THERMAL_PROFILE_PASSIVE_ARMOR" in hdr
    assert "#define BOARD_THERMAL_PASSIVE_SOFT_MC" in hdr

    dts = (fw_dir / "dts" / "raspberry-pi-5-8l.dts").read_text(encoding="utf-8")
    assert dts.startswith("/dts-v1/;")
    assert f'aifw,contract-sha256 = "{c["contract_sha256"]}";' in dts
    assert "clock-frequency = <54000000>;" in dts
    assert "clock-frequency = <50000000>;" in dts
    assert "enable-gpios = <&gpio 214 0>;" in dts
    assert "aifw,pwm-pin = <41>;" in dts
    assert "aifw,tach-pin = <43>;" in dts
    assert "thermal-zones {" in dts
    assert "cpu_thermal: cpu-thermal {" in dts
    assert "cooling-maps {" in dts
    assert "cooling-device = <&fan0 1 1>;" in dts
    assert 'compatible = "nxp,pcf85063a";' in dts
    assert 'compatible = "winbond,w25q128jv", "jedec,spi-nor";' in dts
    assert 'compatible = "ti,dp83848", "ethernet-phy-ieee802.3-c22";' in dts


def test_codegen_refuses_tampered_contract_hash(tmp_path: Path) -> None:
    c = extract_contract(RPI5_DIR / "design.json")
    tampered = copy.deepcopy(c)
    tampered["contract_sha256"] = "0" * 64
    with pytest.raises(ValueError, match="SHA256 lock mismatch"):
        generate_firmware(tampered, tmp_path / "fw")


def test_codegen_refuses_contract_with_drc_errors(tmp_path: Path) -> None:
    design = json.loads((RPI5_DIR / "design.json").read_text(encoding="utf-8"))
    rtc = next(p for p in design["board"]["parts"] if p["id"] == "U_RTC")
    del rtc["bind"]["6"]
    d_file = tmp_path / "design.json"
    d_file.write_text(json.dumps(design), encoding="utf-8")

    c = extract_contract(d_file)
    assert c["static_checks"]["ok"] is False
    with pytest.raises(ValueError, match="blocking DRC error"):
        generate_firmware(c, tmp_path / "fw")
