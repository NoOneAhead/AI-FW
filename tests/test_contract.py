"""Tests for AI-FW generic hardware truth contract extraction & static DRC."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from aifw.contract import (
    CONTRACT_SCHEMA,
    extract_contract,
    verify_contract_hash,
)

RPI5_DIR = Path(r"E:\Project\AI-EDA\build\raspberry-pi-5-8L")
STM32_DIR = Path(r"E:\Project\AI-EDA\build\stm32-industrial-can-rs485-usbc-4L")
LINUX_SBC_DIR = Path(r"E:\Project\AI-EDA\build\linux-sbc-8L")


def test_extract_rpi5_contract_truth(tmp_path: Path) -> None:
    out_file = tmp_path / "hardware_contract.json"
    c = extract_contract(
        RPI5_DIR / "design.json",
        schematic_path=RPI5_DIR / "schematic.json",
        output_path=out_file,
    )
    assert out_file.is_file()
    assert c["schema"] == CONTRACT_SCHEMA
    assert c["board_name"] == "raspberry-pi-5-8L"

    ok_hash, recorded, expected = verify_contract_hash(c)
    assert ok_hash and recorded == expected and len(recorded) == 64

    # Primary controller & board evidence
    assert c["mcu"]["ref"] == "U_SOC"
    assert c["mcu"]["mpn"] == "BCM2712-FCBGA256"
    assert c["mcu"]["total_pins"] == 256
    assert c["mcu"]["bound_pins"] == 91
    assert c["source_evidence"]["layer_count"] == 8
    assert c["source_evidence"]["routed_nets"] == 109
    assert c["source_evidence"]["total_nets"] == 109

    # Static DRC must have zero blocking errors on RPi5 8L
    assert c["static_checks"]["ok"] is True
    assert c["static_checks"]["error_count"] == 0

    # Key pin bindings verified against real design.json
    pins_by_net = {p["net"]: p["pin_num"] for p in c["mcu"]["pins"]}
    expected_pins = {
        "PG_3V3": 212,
        "EN_1V8": 214,
        "PG_1V1": 216,
        "PWR_BTN_N": 209,
        "LED_ACT_SIG": 225,
        "FAN_PWM": 41,
        "FAN_TACH": 43,
        "I2C1_SDA": 7,
        "I2C1_SCL": 8,
        "RTC_INT_N": 195,
        "EEPROM_CS_N": 72,
        "EEPROM_CLK": 74,
        "EEPROM_DO": 76,
        "EEPROM_DI": 108,
        "ETH_CLK50": 204,
        "ETH_MDC": 172,
        "ETH_MDIO": 236,
        "ETH_TXEN": 240,
        "WIFI_CLK": 3,
        "WIFI_RST_N": 35,
        "PCIE_PERST_N": 193,
        "CLK_54M": 218,
        "UART0_TXD": 9,
        "UART0_RXD": 10,
        "DBG_TX": 45,
        "DBG_RX": 47,
    }
    for net, pin_num in expected_pins.items():
        assert pins_by_net[net] == pin_num, f"Unexpected pin for {net}"

    # Clocks
    clks = {clk["ref"]: clk for clk in c["clocks"]}
    assert clks["Y_54M"]["frequency_hz"] == 54_000_000
    assert clks["Y_54M"]["is_primary"] is True
    assert clks["Y_50M"]["frequency_hz"] == 50_000_000

    # Power rails & regulators
    rails = {r["net"]: r for r in c["power_rails"]}
    assert rails["V5V0_IN"]["nominal_mv"] == 5000
    assert rails["V3V3_SYS"]["nominal_mv"] == 3300
    assert rails["V1V8_IO"]["nominal_mv"] == 1800
    assert rails["V1V1_CORE"]["nominal_mv"] == 1100
    assert rails["V1V8_IO"]["regulators"][0]["enable_net"] == "EN_1V8"
    assert rails["V3V3_SYS"]["regulators"][0]["pgood_net"] == "PG_3V3"
    assert rails["V1V1_CORE"]["regulators"][0]["pgood_net"] == "PG_1V1"

    # Verified thermal_power_budget.json ingestion
    assert c["thermal_profiles"] is not None
    assert c["thermal_profiles"]["schema"] == "ThermalPowerBudget/1"
    assert "SKU_A_ACTIVE_PWM" in c["thermal_profiles"]["sku_cooling_profiles"]
    assert "SKU_B_PASSIVE_CNC_ARMOR" in c["thermal_profiles"]["sku_cooling_profiles"]
    assert c["source_evidence"]["thermal_budget_file"] == "thermal_power_budget.json"


def test_thermal_budget_sha256_mismatch_rejected(tmp_path: Path) -> None:
    bad_tb = tmp_path / "thermal_power_budget.json"
    bad_tb.write_text(
        json.dumps(
            {
                "schema": "ThermalPowerBudget/1",
                "source_design_sha256": "f" * 64,
                "sku_cooling_profiles": {},
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="SHA256 mismatch"):
        extract_contract(
            RPI5_DIR / "design.json",
            schematic_path=RPI5_DIR / "schematic.json",
            thermal_budget_path=bad_tb,
        )


def test_extract_generalizes_to_stm32_and_linux_sbc() -> None:
    c_stm = extract_contract(STM32_DIR / "design.json")
    assert c_stm["mcu"]["ref"] == "U_MCU"
    assert c_stm["mcu"]["mpn"] == "STM32G431CBU6"
    assert c_stm["mcu"]["arch_hint"]["arch"] == "arm-cortex-m4"
    assert c_stm["clocks"][0]["frequency_hz"] == 25_000_000
    assert len(c_stm["buses"]["spi"]) == 1
    assert len(c_stm["buses"]["can"]) == 1
    assert len(c_stm["buses"]["rs485"]) == 1
    assert len(c_stm["buses"]["swd"]) == 1
    assert c_stm["buses"]["hdmi"] == []
    assert c_stm["buses"]["dsi"] == []
    assert c_stm["buses"]["csi"] == []
    assert c_stm["static_checks"]["ok"] is True

    c_sbc = extract_contract(LINUX_SBC_DIR / "design.json")
    assert c_sbc["mcu"]["ref"] == "USOC"
    assert c_sbc["mcu"]["mpn"] == "T113M4020DC0"
    assert len(c_sbc["buses"]["rmii"]) == 1
    assert c_sbc["buses"]["hdmi"] == []
    assert c_sbc["buses"]["dsi"] == []
    assert c_sbc["buses"]["csi"] == []
    rails = {r["net"]: r["nominal_mv"] for r in c_sbc["power_rails"]}
    assert "LX_3V3" not in rails
    assert rails["V33"] == 3300
    assert rails["VDD_CORE"] == 1000
    assert rails["VDD_DRAM"] == 1350
    assert c_sbc["static_checks"]["ok"] is True


def test_drc_detects_pin_conflict_and_schematic_mismatch(tmp_path: Path) -> None:
    design = json.loads((RPI5_DIR / "design.json").read_text(encoding="utf-8"))
    schematic = json.loads((RPI5_DIR / "schematic.json").read_text(encoding="utf-8"))

    # Inject conflict: bind MCU pin 2 (unused) ALSO to FAN_PWM (two MCU pins on one signal net)
    soc = next(p for p in design["board"]["parts"] if p["id"] == "U_SOC")
    soc["bind"]["2"] = "FAN_PWM"

    d_file = tmp_path / "design.json"
    s_file = tmp_path / "schematic.json"
    d_file.write_text(json.dumps(design), encoding="utf-8")
    s_file.write_text(json.dumps(schematic), encoding="utf-8")

    c = extract_contract(d_file, schematic_path=s_file)
    assert c["static_checks"]["ok"] is False
    codes = {e["code"] for e in c["static_checks"]["errors"]}
    assert "pin_conflict" in codes
    assert "design_schematic_mismatch" in codes


def test_drc_detects_floating_peripheral_and_dangling_net(tmp_path: Path) -> None:
    design = json.loads((RPI5_DIR / "design.json").read_text(encoding="utf-8"))
    # Disconnect U_RTC pin 6 (SCL, required input) and disconnect J_FAN pin 4 (FAN_PWM)
    rtc = next(p for p in design["board"]["parts"] if p["id"] == "U_RTC")
    del rtc["bind"]["6"]
    fan = next(p for p in design["board"]["parts"] if p["id"] == "J_FAN")
    del fan["bind"]["4"]

    d_file = tmp_path / "design.json"
    d_file.write_text(json.dumps(design), encoding="utf-8")

    c = extract_contract(d_file)
    assert c["static_checks"]["ok"] is False
    codes = {e["code"] for e in c["static_checks"]["errors"]}
    assert "floating_peripheral_pin" in codes
    assert "dangling_net" in codes
    assert "partial_i2c_peer" in codes


def test_drc_detects_multi_driver_and_power_short(tmp_path: Path) -> None:
    design = json.loads((RPI5_DIR / "design.json").read_text(encoding="utf-8"))
    # Short U_RTC ground pin 4 to V3V3_SYS and add second output driver onto EN_1V8
    rtc = next(p for p in design["board"]["parts"] if p["id"] == "U_RTC")
    rtc["bind"]["4"] = "V3V3_SYS"
    # Bind U_PMIC_3V3.4 (PG, role=output) to EN_1V8 (already driven by U_SOC.214 output)
    pmic = next(p for p in design["board"]["parts"] if p["id"] == "U_PMIC_3V3")
    pmic["bind"]["4"] = "EN_1V8"

    d_file = tmp_path / "design.json"
    d_file.write_text(json.dumps(design), encoding="utf-8")

    c = extract_contract(d_file)
    assert c["static_checks"]["ok"] is False
    codes = {e["code"] for e in c["static_checks"]["errors"]}
    assert "power_ground_short" in codes
    assert "multi_driver_contention" in codes


def test_verify_contract_hash_catches_tampering() -> None:
    c = extract_contract(RPI5_DIR / "design.json")
    tampered = copy.deepcopy(c)
    tampered["mcu"]["pins"][0]["pin_num"] = 999
    ok, _, _ = verify_contract_hash(tampered)
    assert ok is False


def test_extract_rpi5_display_and_camera_buses(tmp_path: Path) -> None:
    c = extract_contract(
        RPI5_DIR / "design.json",
        schematic_path=RPI5_DIR / "schematic.json",
    )
    buses = c["buses"]

    # HDMI0 & HDMI1: honest 2-lane TMDS coverage + explicit missing_signals
    assert [b["name"] for b in buses["hdmi"]] == ["HDMI0", "HDMI1"]
    expected_missing = ["d1_p", "d1_n", "d2_p", "d2_n", "ddc_scl", "ddc_sda", "hpd"]

    hdmi0 = buses["hdmi"][0]
    assert len(hdmi0["signals"]) == 4
    assert {s["mcu_pin_num"] for s in hdmi0["signals"].values()} == {243, 244, 245, 246}
    assert [p["ref"] for p in hdmi0["peers"]] == ["J_HDMI0"]
    assert hdmi0["signal_coverage"] == "partial_tmds_2lane"
    assert hdmi0["missing_signals"] == expected_missing

    hdmi1 = buses["hdmi"][1]
    assert len(hdmi1["signals"]) == 4
    assert {s["mcu_pin_num"] for s in hdmi1["signals"].values()} == {247, 248, 249, 250}
    assert [p["ref"] for p in hdmi1["peers"]] == ["J_HDMI1"]
    assert hdmi1["signal_coverage"] == "partial_tmds_2lane"
    assert hdmi1["missing_signals"] == expected_missing

    # MIPI-DSI & MIPI-CSI: 2 pins each + automatic I2C1 control bus resolution via shared connector peer
    assert len(buses["dsi"]) == 1
    dsi = buses["dsi"][0]
    assert len(dsi["signals"]) == 2
    assert {s["mcu_pin_num"] for s in dsi["signals"].values()} == {221, 253}
    assert [p["ref"] for p in dsi["peers"]] == ["J_DSI1"]
    assert dsi["control_i2c"] == "I2C1"

    assert len(buses["csi"]) == 1
    csi = buses["csi"][0]
    assert len(csi["signals"]) == 2
    assert {s["mcu_pin_num"] for s in csi["signals"].values()} == {251, 252}
    assert [p["ref"] for p in csi["peers"]] == ["J_CSI0"]
    assert csi["control_i2c"] == "I2C1"

    # Full 4-lane TMDS + DDC/HPD synthetic check -> must classify as full_tmds_4lane with empty missing_signals
    design = json.loads((RPI5_DIR / "design.json").read_text(encoding="utf-8"))
    soc = next(p for p in design["board"]["parts"] if p["id"] == "U_SOC")
    j_hdmi0 = next(p for p in design["board"]["parts"] if p["id"] == "J_HDMI0")
    unused_soc_pins = [
        s[0]
        for s in soc["package"]["sites"]
        if s[0] not in soc["bind"]
    ]
    extra_nets = [
        "HDMI0_D1_P",
        "HDMI0_D1_N",
        "HDMI0_D2_P",
        "HDMI0_D2_N",
        "HDMI0_DDC_SCL",
        "HDMI0_DDC_SDA",
        "HDMI0_HPD",
    ]
    base_j_pin = max(int(s[0]) for s in j_hdmi0["package"]["sites"]) + 1
    for offset, net_name in enumerate(extra_nets):
        soc_pin = unused_soc_pins[offset]
        j_pin = str(base_j_pin + offset)
        j_hdmi0["package"]["sites"].append([j_pin, net_name, "passive", 0, 0])
        soc["bind"][soc_pin] = net_name
        j_hdmi0["bind"][j_pin] = net_name
    d_file = tmp_path / "design_full_hdmi.json"
    d_file.write_text(json.dumps(design), encoding="utf-8")

    c_full = extract_contract(d_file)
    full_hdmi0 = next(b for b in c_full["buses"]["hdmi"] if b["name"] == "HDMI0")
    assert full_hdmi0["signal_coverage"] == "full_tmds_4lane"
    assert full_hdmi0["missing_signals"] == []
