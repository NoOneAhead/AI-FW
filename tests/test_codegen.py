"""Tests for contract-locked firmware & Device Tree Source (.dts) generation."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from aifw.codegen import generate_firmware
from aifw.contract import extract_contract

RPI5_DIR = Path(r"E:\Project\AI-EDA\build\raspberry-pi-5-8L")
STM32_DIR = Path(r"E:\Project\AI-EDA\build\stm32-industrial-can-rs485-usbc-4L")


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

    # Display & camera aliases + /soc nodes
    assert "hdmi0 = &hdmi0;" in dts
    assert "hdmi1 = &hdmi1;" in dts
    assert "dsi0 = &dsi0;" in dts
    assert "csi0 = &csi0;" in dts
    assert "hdmi0: hdmi@7ef00700 {" in dts
    assert "hdmi1: hdmi@7ef05700 {" in dts
    assert 'compatible = "aifw,hdmi-tx";' in dts
    assert 'aifw,part-ref = "J_HDMI0";' in dts
    assert 'aifw,part-ref = "J_HDMI1";' in dts
    assert "aifw,pins = <243 244 245 246>;" in dts
    assert "aifw,pins = <247 248 249 250>;" in dts
    assert 'aifw,signal-coverage = "partial_tmds_2lane";' in dts
    assert "dsi0: dsi@7d518000 {" in dts
    assert 'compatible = "aifw,mipi-dsi";' in dts
    assert 'aifw,part-ref = "J_DSI1";' in dts
    assert "aifw,pins = <253 221>;" in dts
    assert "csi0: csi@7d51a000 {" in dts
    assert 'compatible = "aifw,mipi-csi";' in dts
    assert 'aifw,part-ref = "J_CSI0";' in dts
    assert "aifw,pins = <251 252>;" in dts
    assert dts.count("aifw,i2c-ctrl = <&i2c1>;") == 2


def test_stm32_dts_omits_display_and_camera_nodes(tmp_path: Path) -> None:
    c = extract_contract(STM32_DIR / "design.json")
    fw_dir = tmp_path / "stm32_fw"
    manifest = generate_firmware(c, fw_dir)
    dts_files = list((fw_dir / "dts").glob("*.dts"))
    assert len(dts_files) == 1
    dts = dts_files[0].read_text(encoding="utf-8")
    for forbidden in (
        "aifw,hdmi-tx",
        "aifw,mipi-dsi",
        "aifw,mipi-csi",
        "hdmi0",
        "dsi0",
        "csi0",
    ):
        assert forbidden not in dts, f"Non-display STM32 DTS unexpectedly contains '{forbidden}'"

    # Cortex-M bare-metal artifacts, Zephyr overlay & OpenOCD config must be generated
    assert "cortex_m_baremetal" in manifest
    for rel in (
        "arch/startup_cortex_m.S",
        "arch/linker.ld",
        "include/factory_test.h",
        "src/factory_test.c",
        "include/mcu_bsp.h",
        "src/mcu_bsp.c",
        "zephyr/board.overlay",
        "flash/flash_openocd.cfg",
    ):
        assert (fw_dir / rel).is_file(), f"Missing Cortex-M generated artifact {rel}"

    ld_text = (fw_dir / "arch" / "linker.ld").read_text(encoding="utf-8")
    assert "ORIGIN = 0x08000000, LENGTH = 128K" in ld_text
    assert "ORIGIN = 0x20000000, LENGTH = 32K" in ld_text
    assert ".aifw_manifest" in ld_text

    bsp_text = (fw_dir / "src" / "mcu_bsp.c").read_text(encoding="utf-8")
    assert "0x40021000UL" in bsp_text
    assert "0x48000000UL" in bsp_text
    assert "0x40003000UL" in bsp_text
    assert "iwdg_init_and_kick" in bsp_text

    ovl_text = (fw_dir / "zephyr" / "board.overlay").read_text(encoding="utf-8")
    for tok in ("aliases {", "&leds {", "&spi1 {", "&fdcan1 {", "&usart1 {", "&iwdg {"):
        assert tok in ovl_text

    cfg_text = (fw_dir / "flash" / "flash_openocd.cfg").read_text(encoding="utf-8")
    for tok in (
        "Pin 1: VREF",
        "Pin 2: GND",
        "Pin 3: SWDIO",
        "Pin 4: SWCLK",
        "target/stm32g4x.cfg",
        "flash write_image erase",
        "verify_image",
    ):
        assert tok in cfg_text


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
