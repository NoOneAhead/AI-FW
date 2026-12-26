"""Generic Hardware Truth Contract Extractor & Static Pre-Codegen DRC.

Reads any AI-EDA `design.json` (+ optional paired `schematic.json`), auto-detects
the primary MCU/SoC/FPGA, extracts deterministic pin maps, power rails & sequencing
topology, clock tree, buses, and slave peripherals, runs pre-codegen pin-conflict
and floating-peripheral DRC checks, and seals the result with a canonical SHA256
contract hash lock (`HardwareContract/1`).
"""

from __future__ import annotations

import collections
import hashlib
import json
import re
from pathlib import Path
from typing import Any

CONTRACT_SCHEMA = "HardwareContract/1"

# Well-known silicon profiles used strictly for datasheet-standard protocol
# metadata (never overrides netlist-extracted pins, nets, or voltages).
KNOWN_SLAVE_PROFILES: list[tuple[str, dict[str, Any]]] = [
    (
        "W25Q128",
        {
            "device_class": "spi_nor_flash",
            "compatible": ["winbond,w25q128jv", "jedec,spi-nor"],
            "bus_type": "spi",
            "jedec_id": 0xEF4018,
            "capacity_bytes": 16 * 1024 * 1024,
            "max_freq_hz": 104_000_000,
        },
    ),
    (
        "PCF85063",
        {
            "device_class": "i2c_rtc",
            "compatible": ["nxp,pcf85063a"],
            "bus_type": "i2c",
            "i2c_addr_7bit": 0x51,
            "reg_ctrl1": 0x00,
            "reg_ctrl2": 0x01,
            "reg_ram": 0x03,
            "reg_seconds": 0x04,
        },
    ),
    (
        "DP83848",
        {
            "device_class": "ethernet_phy",
            "compatible": ["ti,dp83848"],
            "bus_type": "rmii",
            "mdio_addr": 0x01,
            "phy_id1": 0x2000,
            "phy_id2": 0x5C90,
            "phy_id2_mask": 0xFFF0,
            "refclk_hz": 50_000_000,
        },
    ),
    (
        "CYW43455",
        {
            "device_class": "wifi_bt_sdio",
            "compatible": ["brcm,bcm4329-fmac"],
            "bus_type": "sdio",
        },
    ),
    (
        "MT53E",
        {
            "device_class": "lpddr4x_dram",
            "compatible": ["jedec,lpddr4x"],
            "bus_type": "ddr",
        },
    ),
    (
        "MT41K",
        {
            "device_class": "ddr3l_dram",
            "compatible": ["jedec,ddr3"],
            "bus_type": "ddr",
        },
    ),
    (
        "USB2514",
        {
            "device_class": "usb_hub",
            "compatible": ["microchip,usb2514b"],
            "bus_type": "usb",
            "downstream_ports": 4,
        },
    ),
    (
        "TPS62130",
        {
            "device_class": "buck_regulator",
            "compatible": ["ti,tps62130"],
            "bus_type": "power",
        },
    ),
    (
        "TLV62569",
        {
            "device_class": "buck_regulator",
            "compatible": ["ti,tlv62569"],
            "bus_type": "power",
        },
    ),
    (
        "AP2112K",
        {
            "device_class": "ldo_regulator",
            "compatible": ["diodes,ap2112k"],
            "bus_type": "power",
        },
    ),
    (
        "TLV755",
        {
            "device_class": "ldo_regulator",
            "compatible": ["ti,tlv755"],
            "bus_type": "power",
        },
    ),
    (
        "SN65HVD230",
        {
            "device_class": "can_transceiver",
            "compatible": ["ti,sn65hvd230"],
            "bus_type": "can",
        },
    ),
    (
        "TCAN332",
        {
            "device_class": "can_transceiver",
            "compatible": ["ti,tcan332"],
            "bus_type": "can",
        },
    ),
    (
        "THVD1450",
        {
            "device_class": "rs485_transceiver",
            "compatible": ["ti,thvd1450"],
            "bus_type": "rs485",
        },
    ),
    (
        "CP2102",
        {
            "device_class": "usb_uart_bridge",
            "compatible": ["silabs,cp2102n"],
            "bus_type": "uart",
        },
    ),
]

NON_CONTROLLER_MPN_TOKENS = (
    "MT53",
    "MT41",
    "MT60",
    "W25Q",
    "MX25",
    "GD25",
    "AT25",
    "ZDSD",
    "DP838",
    "LAN87",
    "KSZ8",
    "USB2514",
    "PCF85063",
    "DS3231",
    "TPS62",
    "TLV62",
    "TLV75",
    "AP2112",
    "AMS1117",
    "SN65HVD",
    "TCAN",
    "THVD",
    "CP2102",
    "USBLC6",
    "ESD2",
    "CYW43",
    "DSC1001",
    "SIT8008",
    "ABM",
    "REF34",
    "TLV900",
    "ADS78",
    "INA240",
    "UCC27",
)

CONTROLLER_MPN_FAMILIES: list[tuple[str, dict[str, Any]]] = [
    (
        "BCM2712",
        {
            "arch": "aarch64",
            "cpu": "cortex-a76",
            "vendor": "brcm",
            "dt_compatible": "brcm,bcm2712",
            "recommended_cross_cc": "aarch64-none-elf-gcc",
        },
    ),
    (
        "BCM2711",
        {
            "arch": "aarch64",
            "cpu": "cortex-a72",
            "vendor": "brcm",
            "dt_compatible": "brcm,bcm2711",
            "recommended_cross_cc": "aarch64-none-elf-gcc",
        },
    ),
    (
        "STM32G4",
        {
            "arch": "arm-cortex-m4",
            "cpu": "cortex-m4",
            "vendor": "st",
            "dt_compatible": "st,stm32g4",
            "recommended_cross_cc": "arm-none-eabi-gcc",
        },
    ),
    (
        "STM32F4",
        {
            "arch": "arm-cortex-m4",
            "cpu": "cortex-m4",
            "vendor": "st",
            "dt_compatible": "st,stm32f4",
            "recommended_cross_cc": "arm-none-eabi-gcc",
        },
    ),
    (
        "STM32G0",
        {
            "arch": "arm-cortex-m0+",
            "cpu": "cortex-m0plus",
            "vendor": "st",
            "dt_compatible": "st,stm32g0",
            "recommended_cross_cc": "arm-none-eabi-gcc",
        },
    ),
    (
        "STM32F1",
        {
            "arch": "arm-cortex-m3",
            "cpu": "cortex-m3",
            "vendor": "st",
            "dt_compatible": "st,stm32f1",
            "recommended_cross_cc": "arm-none-eabi-gcc",
        },
    ),
    (
        "STM32",
        {
            "arch": "arm-cortex-m",
            "cpu": "cortex-m",
            "vendor": "st",
            "dt_compatible": "st,stm32",
            "recommended_cross_cc": "arm-none-eabi-gcc",
        },
    ),
    (
        "T113",
        {
            "arch": "arm-cortex-a7",
            "cpu": "cortex-a7",
            "vendor": "allwinner",
            "dt_compatible": "allwinner,sun8i-t113s",
            "recommended_cross_cc": "arm-none-eabi-gcc",
        },
    ),
    (
        "ESP32",
        {
            "arch": "xtensa-or-riscv",
            "cpu": "esp32",
            "vendor": "espressif",
            "dt_compatible": "espressif,esp32",
            "recommended_cross_cc": "riscv32-unknown-elf-gcc",
        },
    ),
    (
        "RP2040",
        {
            "arch": "arm-cortex-m0+",
            "cpu": "cortex-m0plus",
            "vendor": "raspberrypi",
            "dt_compatible": "raspberrypi,rp2040",
            "recommended_cross_cc": "arm-none-eabi-gcc",
        },
    ),
    (
        "XC7",
        {
            "arch": "fpga-artix7",
            "cpu": "softcore-optional",
            "vendor": "xlnx",
            "dt_compatible": "xlnx,artix7",
            "recommended_cross_cc": None,
        },
    ),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def compute_contract_sha256(contract: dict[str, Any]) -> str:
    """Compute canonical SHA256 over the contract payload excluding `contract_sha256`."""
    payload = {k: v for k, v in contract.items() if k != "contract_sha256"}
    return sha256_bytes(canonical_json_bytes(payload))


def verify_contract_hash(contract: dict[str, Any]) -> tuple[bool, str, str]:
    recorded = str(contract.get("contract_sha256", ""))
    expected = compute_contract_sha256(contract)
    return (recorded == expected and len(recorded) == 64), recorded, expected


def sanitize_c_ident(name: str) -> str:
    ident = re.sub(r"[^A-Za-z0-9]+", "_", name.strip()).strip("_").upper()
    if not ident:
        ident = "UNNAMED"
    if ident[0].isdigit():
        ident = "N_" + ident
    return ident


def _pin_sort_key(pin: str) -> tuple[int, int, str]:
    if pin.isdigit():
        return (0, int(pin), pin)
    m = re.match(r"^([A-Za-z]+)(\d+)$", pin)
    if m:
        return (1, int(m.group(2)), m.group(1))
    return (2, 0, pin)


def _pin_numeric(pin: str) -> int | None:
    return int(pin) if pin.isdigit() else None


def _is_passive_ref(ref: str, sites_count: int) -> bool:
    if sites_count > 2:
        return False
    upper = ref.upper()
    return upper.startswith(("C_", "R_", "L_", "FB_", "C", "R", "L")) and not upper.startswith(
        ("CON", "LED", "LDO")
    )


def _is_resistor(part: dict[str, Any]) -> bool:
    ref = part["id"].upper()
    kind = str(part.get("package", {}).get("kind", "")).upper()
    mpn = str(part.get("mpn", "")).upper()
    return (
        len(part.get("package", {}).get("sites", [])) == 2
        and (
            ref.startswith(("R_", "R"))
            or kind.startswith("R0")
            or mpn.startswith(("RC0", "CRCW", "ERJ"))
        )
        and not ref.startswith(("RJ", "RTC"))
    )


def _is_capacitor(part: dict[str, Any]) -> bool:
    ref = part["id"].upper()
    kind = str(part.get("package", {}).get("kind", "")).upper()
    mpn = str(part.get("mpn", "")).upper()
    return (
        len(part.get("package", {}).get("sites", [])) == 2
        and (
            ref.startswith(("C_", "C"))
            or kind.startswith("C0")
            or mpn.startswith(("C0603", "C0805", "C0402", "CL21", "CL10", "GRM"))
        )
        and not ref.startswith(("CON", "CAN", "CYW"))
    )


def _is_clock_source(part: dict[str, Any]) -> bool:
    ref = part["id"].upper()
    kind = str(part.get("package", {}).get("kind", "")).upper()
    mpn = str(part.get("mpn", "")).upper()
    return (
        ref.startswith("Y")
        or "OSC" in kind
        or "XTAL" in kind
        or mpn.startswith(("DSC1001", "SIT8008", "ABM", "ASE", "ECS-"))
    )


def _parse_frequency_hz(*texts: str) -> int | None:
    for text in texts:
        if not text:
            continue
        # Match patterns like 54M, 50M, 25.000MHZ, 8.000MHZ, 32.768KHZ, CLK_54M, ETH_CLK50
        m = re.search(r"(\d+(?:\.\d+)?)\s*(GHZ|MHZ|KHZ|HZ)\b", text, re.IGNORECASE)
        if m:
            val = float(m.group(1))
            unit = m.group(2).upper()
            mult = {"GHZ": 1_000_000_000, "MHZ": 1_000_000, "KHZ": 1_000, "HZ": 1}[unit]
            return int(round(val * mult))
        m = re.search(r"(?:^|[-_])(\d+(?:\.\d+)?)M(?:\b|[-_]|$)", text, re.IGNORECASE)
        if m:
            return int(round(float(m.group(1)) * 1_000_000))
        m = re.search(r"CLK(\d+)(?:\b|[-_]|$)", text, re.IGNORECASE)
        if m:
            num = int(m.group(1))
            if 1 <= num <= 500:
                return num * 1_000_000
    return None


def _parse_rail_millivolts(net_name: str) -> int | None:
    upper = net_name.upper()
    if upper in ("GND", "AGND", "DGND", "PGND", "VSS", "VSS_ANA", "SHIELD_GND") or upper.endswith(
        "_GND"
    ):
        return 0
    # Match e.g. V3V3_SYS, V5V0_IN, V1V8_IO, V1V1_CORE, 3V3, 1V35, VDD_3V3, +5V, V33, V5_USB
    m = re.search(r"(?:^|[^A-Z0-9])V?(\d+)V(\d+)(?:[^0-9]|$)", upper)
    if m:
        whole = int(m.group(1))
        frac = m.group(2)
        return int(round(float(f"{whole}.{frac}") * 1000))
    m = re.search(r"(?:^|[^A-Z0-9])V?(\d+)V(?:$|_)", upper)
    if m:
        return int(m.group(1)) * 1000
    if upper in ("V33", "VDD33", "VCC33") or upper.startswith(("V33_", "VDD33_")):
        return 3300
    if upper in ("V18", "VDD18") or upper.startswith(("V18_", "VDD18_")):
        return 1800
    if upper in ("V5", "V50", "V5_USB") or upper.startswith(("V5_", "V50_")):
        return 5000
    return None


NON_RAIL_PREFIXES = ("PG_", "EN_", "FB_", "SS_", "SW_", "LX_", "BST_", "BOOT_")


def _is_power_or_ground_net(net_name: str, net_roles: set[str]) -> bool:
    upper = net_name.upper()
    if upper.startswith(NON_RAIL_PREFIXES):
        return False
    if upper in ("GND", "AGND", "DGND", "PGND", "VSS", "VCC", "VDD", "VBUS"):
        return True
    if _parse_rail_millivolts(net_name) is not None:
        return True
    if net_roles & {"power", "ground", "source"}:
        return True
    return False


def _match_slave_profile(mpn: str) -> dict[str, Any] | None:
    upper = mpn.upper()
    for token, profile in KNOWN_SLAVE_PROFILES:
        if token in upper:
            return dict(profile)
    return None


def _infer_controller_arch(mpn: str) -> dict[str, Any]:
    upper = mpn.upper()
    for token, info in CONTROLLER_MPN_FAMILIES:
        if token in upper:
            return dict(info)
    return {
        "arch": "unknown",
        "cpu": "unknown",
        "vendor": "generic",
        "dt_compatible": f"generic,{sanitize_c_ident(mpn).lower().replace('_', '-')}",
        "recommended_cross_cc": None,
    }


def _select_primary_mcu(
    parts: list[dict[str, Any]], mcu_ref: str | None = None
) -> dict[str, Any]:
    if mcu_ref:
        for p in parts:
            if p["id"] == mcu_ref:
                return p
        raise ValueError(f"Specified mcu_ref '{mcu_ref}' not found in design.json parts")

    best_part: dict[str, Any] | None = None
    best_score = -10**9
    for p in parts:
        ref = p["id"]
        ref_u = ref.upper()
        mpn_u = str(p.get("mpn", "")).upper()
        sites = p.get("package", {}).get("sites", [])
        if len(sites) < 8:
            continue
        if ref_u.startswith(("J", "C", "R", "L", "D", "SW", "Y")):
            continue
        if any(tok in mpn_u for tok in NON_CONTROLLER_MPN_TOKENS):
            continue

        score = 0
        if any(tok in mpn_u for tok, _ in CONTROLLER_MPN_FAMILIES):
            score += 500
        if any(tok in ref_u for tok in ("SOC", "MCU", "CPU", "FPGA", "MPU")):
            score += 300
        if ref_u.startswith("U"):
            score += 50
        # Count bound non-power/non-ground signal pins
        site_roles = {s[0]: s[2] for s in sites}
        sig_pins = sum(
            1
            for pin in p.get("bind", {})
            if site_roles.get(pin) not in ("power", "ground", "unused", "nc")
        )
        score += sig_pins * 3 + len(sites)
        if score > best_score:
            best_score = score
            best_part = p

    if best_part is None:
        raise ValueError("Unable to auto-detect primary MCU/SoC/FPGA in design.json")
    return best_part


def _classify_signal(net: str, site_name: str, role: str) -> str:
    n = net.upper()
    s = site_name.upper()
    if role == "ground" or n in ("GND", "AGND", "DGND", "PGND", "VSS"):
        return "ground"
    if role == "power" or (
        _parse_rail_millivolts(n) is not None
        and not n.startswith(("PG_", "EN_", "FB_", "SS_", "SW_"))
    ):
        return "power"
    if n.startswith(("PG_", "EN_", "PWR_BTN")):
        return "power_seq"
    if "FAN_PWM" in n:
        return "fan_pwm"
    if "FAN_TACH" in n:
        return "fan_tach"
    if n.startswith(("CLK_", "XTAL", "HSE", "OSC")) or n.endswith(("CLK50", "CLK25", "CLK24")):
        return "clock"
    if "I2C" in n or s.endswith(("SDA", "SCL", "SDA1", "SCL1")):
        return "i2c"
    if n.startswith(("EEPROM_", "FLASH_", "SPI")) or any(
        k in n for k in ("_MOSI", "_MISO", "_SCLK", "_CE0", "_CS_N")
    ):
        if n.startswith("DDR_"):
            return "ddr"
        return "spi"
    if n.startswith("ETH_") or "RMII" in n or "MDIO" in n or "MDC" in n:
        return "rmii"
    if n.startswith(("UART", "DBG_TX", "DBG_RX", "USART")):
        return "uart"
    if n.startswith(("WIFI_", "SD_")):
        return "sdio"
    if n.startswith("PCIE_"):
        return "pcie"
    if n.startswith("DDR_"):
        return "ddr"
    if n.startswith("USB"):
        return "usb"
    if re.match(r"^HDMI\d*_", n):
        return "hdmi"
    if re.match(r"^CSI\d*_", n):
        return "csi"
    if re.match(r"^DSI\d*_", n):
        return "dsi"
    if n.startswith("CAN"):
        return "can"
    if "485" in n:
        return "rs485"
    if n.startswith("SWD") or n in ("SWDIO", "SWCLK"):
        return "swd"
    if "LED" in n:
        return "led"
    if "PWM" in n:
        return "pwm"
    if "INT" in n:
        return "interrupt"
    if "RST" in n or "RESET" in n:
        return "reset"
    if n.startswith("GPIO"):
        return "gpio"
    return "signal"


def _trace_series_peers(
    net_name: str,
    part_by_id: dict[str, dict[str, Any]],
    net_terminals: dict[str, list[dict[str, Any]]],
    exclude_ref: str,
) -> list[dict[str, Any]]:
    """Trace 1-hop across 2-pin series resistors to find downstream loads (e.g. LEDs, pull-ups)."""
    traced: list[dict[str, Any]] = []
    for term in net_terminals.get(net_name, []):
        ref = term["part"]
        if ref == exclude_ref:
            continue
        p = part_by_id.get(ref)
        if not p or not _is_resistor(p):
            continue
        for pin, other_net in p.get("bind", {}).items():
            if other_net == net_name:
                continue
            for far in net_terminals.get(other_net, []):
                if far["part"] == ref:
                    continue
                traced.append(
                    {
                        "via": ref,
                        "via_mpn": p.get("mpn", ""),
                        "far_net": other_net,
                        "part": far["part"],
                        "mpn": far["mpn"],
                        "pin": far["pin"],
                        "site_name": far["site_name"],
                        "role": far["role"],
                    }
                )
    return traced


def _extract_power_rails(
    parts: list[dict[str, Any]],
    part_by_id: dict[str, dict[str, Any]],
    net_terminals: dict[str, list[dict[str, Any]]],
    mcu_ref: str,
    mcu_net_to_pin: dict[str, list[str]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rails: list[dict[str, Any]] = []
    rail_names: list[str] = []

    for net, terms in sorted(net_terminals.items()):
        roles = {t["role"] for t in terms}
        if _is_power_or_ground_net(net, roles):
            rail_names.append(net)

    for net in rail_names:
        terms = net_terminals[net]
        mv = _parse_rail_millivolts(net)
        is_ground = mv == 0 or net.upper() in ("GND", "AGND", "DGND", "PGND", "VSS")

        regulators: list[dict[str, Any]] = []
        decoupling_caps = 0
        powered_ics: list[str] = []
        seen_ics: set[str] = set()

        for t in terms:
            p = part_by_id[t["part"]]
            if _is_capacitor(p):
                decoupling_caps += 1
                continue
            if not is_ground:
                site_u = t["site_name"].upper()
                if t["role"] == "source" or site_u in ("VOUT", "VOS", "VBUS"):
                    # Inspect regulator/source part for VIN, EN, PG
                    site_map = {s[0]: (s[1], s[2]) for s in p["package"]["sites"]}
                    vin_nets: set[str] = set()
                    en_net = None
                    pg_net = None
                    for ppin, pnet in p.get("bind", {}).items():
                        sname, _srole = site_map.get(ppin, ("", ""))
                        su = sname.upper()
                        if su in ("VIN", "PVIN", "PVIN1", "PVIN2", "AVIN", "IN"):
                            vin_nets.add(pnet)
                        elif su in ("EN", "ENABLE", "SHDN_N"):
                            en_net = pnet
                        elif su in ("PG", "PGOOD", "PG_N"):
                            pg_net = pnet
                    reg_info: dict[str, Any] = {
                        "ref": p["id"],
                        "mpn": p.get("mpn", ""),
                        "input_rails": sorted(vin_nets),
                        "enable_net": en_net,
                        "enable_mcu_pins": mcu_net_to_pin.get(en_net, []) if en_net else [],
                        "pgood_net": pg_net,
                        "pgood_mcu_pins": mcu_net_to_pin.get(pg_net, []) if pg_net else [],
                    }
                    regulators.append(reg_info)
                elif p["id"].upper().startswith("U") and p["id"] not in seen_ics:
                    seen_ics.add(p["id"])
                    powered_ics.append(p["id"])

        # Prefer active regulator ICs (U_* / parts with PG/EN/VIN) ahead of passive buck inductors (L_*)
        regulators.sort(
            key=lambda reg: (
                not str(reg.get("ref", "")).upper().startswith("U"),
                reg.get("pgood_net") is None and reg.get("enable_net") is None,
                str(reg.get("ref", "")),
            )
        )
        if mv is None and not is_ground:
            for reg in regulators:
                reg_mv = _parse_rail_millivolts(reg.get("mpn", ""))
                if reg_mv is not None and reg_mv > 0:
                    mv = reg_mv
                    break
        rails.append(
            {
                "net": net,
                "macro_name": f"BOARD_RAIL_{sanitize_c_ident(net)}_MV",
                "nominal_mv": mv,
                "kind": "ground" if is_ground else "supply",
                "terminal_count": len(terms),
                "decoupling_cap_count": decoupling_caps,
                "mcu_pins": sorted(mcu_net_to_pin.get(net, []), key=_pin_sort_key),
                "regulators": regulators,
                "powered_ics": sorted(powered_ics),
            }
        )

    # Extract power sequencing & supervisory control signals on MCU
    seq_signals: list[dict[str, Any]] = []
    mcu_part = part_by_id[mcu_ref]
    mcu_sites = {s[0]: (s[1], s[2]) for s in mcu_part["package"]["sites"]}
    for pin, net in sorted(mcu_part.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0])):
        sname, role = mcu_sites.get(pin, ("", ""))
        n_u = net.upper()
        if any(
            n_u.startswith(pref)
            for pref in ("PG_", "EN_", "PWR_BTN", "LED_ACT", "PCIE_PERST", "WIFI_RST", "RTC_INT")
        ):
            active_low = n_u.endswith("_N")
            series_peers = _trace_series_peers(net, part_by_id, net_terminals, mcu_ref)
            direct_peers = [
                {"part": t["part"], "mpn": t["mpn"], "pin": t["pin"], "site_name": t["site_name"]}
                for t in net_terminals.get(net, [])
                if t["part"] != mcu_ref
            ]
            pull_up_rail = None
            for sp in series_peers:
                if _parse_rail_millivolts(sp["far_net"]) not in (None, 0):
                    pull_up_rail = sp["far_net"]
                    break
            seq_signals.append(
                {
                    "net": net,
                    "macro_name": f"BOARD_PIN_{sanitize_c_ident(net)}",
                    "mcu_pin": pin,
                    "mcu_pin_num": _pin_numeric(pin),
                    "site_name": sname,
                    "direction": role,
                    "active_low": active_low,
                    "pull_up_rail": pull_up_rail,
                    "direct_peers": direct_peers,
                    "series_peers": series_peers,
                }
            )

    return rails, seq_signals


def _extract_clocks(
    parts: list[dict[str, Any]],
    net_terminals: dict[str, list[dict[str, Any]]],
    mcu_ref: str,
) -> list[dict[str, Any]]:
    clocks: list[dict[str, Any]] = []
    for p in parts:
        if not _is_clock_source(p):
            continue
        site_map = {s[0]: (s[1], s[2]) for s in p["package"]["sites"]}
        out_nets: list[str] = []
        en_net = None
        supply_net = None
        for pin, net in sorted(p.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0])):
            sname, role = site_map.get(pin, ("", ""))
            su = sname.upper()
            if role == "output" or su in ("OUT", "CLK", "CLKOUT", "X1", "X2", "XTAL1", "XTAL2"):
                out_nets.append(net)
            elif role == "power" or su in ("VDD", "VCC"):
                supply_net = net
            elif su in ("EN", "OE", "STBY"):
                en_net = net
        # Passive 2-pin crystals have both pins passive
        if not out_nets:
            out_nets = [
                net
                for pin, net in sorted(p.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0]))
                if net.upper() != "GND"
            ]
        primary_net = out_nets[0] if out_nets else ""
        freq_hz = _parse_frequency_hz(p.get("mpn", ""), p["id"], primary_net)
        consumers: list[dict[str, Any]] = []
        mcu_pins: list[str] = []
        for onet in out_nets:
            for t in net_terminals.get(onet, []):
                if t["part"] == p["id"]:
                    continue
                if t["part"] == mcu_ref:
                    mcu_pins.append(t["pin"])
                consumers.append(
                    {
                        "part": t["part"],
                        "mpn": t["mpn"],
                        "pin": t["pin"],
                        "site_name": t["site_name"],
                        "net": onet,
                    }
                )
        clocks.append(
            {
                "ref": p["id"],
                "mpn": p.get("mpn", ""),
                "package_kind": p.get("package", {}).get("kind", ""),
                "net": primary_net,
                "all_output_nets": out_nets,
                "macro_name": f"BOARD_CLK_{sanitize_c_ident(primary_net or p['id'])}_HZ",
                "frequency_hz": freq_hz,
                "supply_rail": supply_net,
                "enable_net": en_net,
                "mcu_pins": sorted(mcu_pins, key=_pin_sort_key),
                "consumers": consumers,
                "is_primary": False,
            }
        )

    # Mark primary system clock (prefer MCU-connected non-ETH clock, highest priority)
    if clocks:
        def _clk_rank(c: dict[str, Any]) -> tuple[int, int, int]:
            has_mcu = 1 if c["mcu_pins"] else 0
            not_eth = 0 if "ETH" in c["net"].upper() else 1
            freq = c["frequency_hz"] or 0
            return (has_mcu, not_eth, freq)

        best = max(clocks, key=_clk_rank)
        best["is_primary"] = True

    clocks.sort(key=lambda c: (0 if c["is_primary"] else 1, c["ref"]))
    return clocks


def _extract_buses_and_peripherals(
    parts: list[dict[str, Any]],
    part_by_id: dict[str, dict[str, Any]],
    net_terminals: dict[str, list[dict[str, Any]]],
    mcu_ref: str,
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    mcu_part = part_by_id[mcu_ref]
    mcu_sites = {s[0]: (s[1], s[2]) for s in mcu_part["package"]["sites"]}
    mcu_net_pin: dict[str, dict[str, Any]] = {}
    for pin, net in sorted(mcu_part.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0])):
        sname, role = mcu_sites.get(pin, ("", ""))
        if net not in mcu_net_pin:
            mcu_net_pin[net] = {
                "net": net,
                "mcu_pin": pin,
                "mcu_pin_num": _pin_numeric(pin),
                "site_name": sname,
                "role": role,
                "macro_name": f"BOARD_PIN_{sanitize_c_ident(net)}",
            }

    def _peers_for_nets(nets: list[str]) -> list[dict[str, Any]]:
        seen: dict[str, dict[str, Any]] = {}
        for net in nets:
            for t in net_terminals.get(net, []):
                ref = t["part"]
                if ref == mcu_ref:
                    continue
                p = part_by_id[ref]
                if _is_capacitor(p) or _is_resistor(p):
                    continue
                if ref not in seen:
                    prof = _match_slave_profile(p.get("mpn", ""))
                    seen[ref] = {
                        "ref": ref,
                        "mpn": p.get("mpn", ""),
                        "package_kind": p.get("package", {}).get("kind", ""),
                        "is_connector": ref.upper().startswith("J"),
                        "profile": prof,
                        "connected_signals": [],
                    }
                seen[ref]["connected_signals"].append(
                    {"net": net, "pin": t["pin"], "site_name": t["site_name"], "role": t["role"]}
                )
        return [seen[k] for k in sorted(seen)]

    buses: dict[str, list[dict[str, Any]]] = {
        "i2c": [],
        "spi": [],
        "uart": [],
        "rmii": [],
        "sdio": [],
        "pwm_fan": [],
        "pcie": [],
        "usb": [],
        "can": [],
        "rs485": [],
        "swd": [],
        "ddr": [],
        "hdmi": [],
        "dsi": [],
        "csi": [],
    }

    # 1. I2C buses
    i2c_groups: dict[str, dict[str, Any]] = collections.defaultdict(dict)
    for net, info in mcu_net_pin.items():
        m = re.match(r"^(I2C\d*)_(SDA|SCL)$", net, re.IGNORECASE)
        if m:
            bus_name = m.group(1).upper()
            i2c_groups[bus_name][m.group(2).lower()] = info
    for bus_name, sigs in sorted(i2c_groups.items()):
        nets = [v["net"] for v in sigs.values()]
        peers = _peers_for_nets(nets)
        # Attach RTC interrupt pin if any slave has an INT pin bound to MCU
        extra_signals: dict[str, Any] = {}
        for peer in peers:
            p = part_by_id[peer["ref"]]
            for ppin, pnet in p.get("bind", {}).items():
                if pnet in mcu_net_pin and "INT" in pnet.upper():
                    extra_signals["irq"] = mcu_net_pin[pnet]
        buses["i2c"].append(
            {
                "name": bus_name,
                "signals": {**sigs, **extra_signals},
                "peers": peers,
            }
        )

    # 2. SPI buses
    spi_groups: dict[str, dict[str, Any]] = collections.defaultdict(dict)
    for net, info in mcu_net_pin.items():
        m = re.match(
            r"^(EEPROM|FLASH|SPI\d*)_(CLK|SCLK|SCK|CS_N|CS\d*|CE\d*|MOSI|MISO|DI|DO)$",
            net,
            re.IGNORECASE,
        )
        if m:
            prefix = m.group(1).upper()
            sig_raw = m.group(2).upper()
            role_key = {
                "CLK": "sclk",
                "SCLK": "sclk",
                "SCK": "sclk",
                "MOSI": "mosi",
                "DI": "mosi",
                "MISO": "miso",
                "DO": "miso",
                "CS_N": "cs",
                "CS": "cs",
                "CS0": "cs",
                "CE0": "cs",
            }.get(sig_raw, sig_raw.lower())
            bus_name = f"{prefix}_SPI" if prefix in ("EEPROM", "FLASH") else prefix
            spi_groups[bus_name][role_key] = info
    for bus_name, sigs in sorted(spi_groups.items()):
        nets = [v["net"] for v in sigs.values()]
        buses["spi"].append(
            {
                "name": bus_name,
                "signals": sigs,
                "peers": _peers_for_nets(nets),
            }
        )

    # 3. UART buses
    uart_groups: dict[str, dict[str, Any]] = collections.defaultdict(dict)
    for net, info in mcu_net_pin.items():
        m = re.match(r"^(UART\d*|USART\d*|DBG)_(TXD?|RXD?)$", net, re.IGNORECASE)
        if m:
            prefix = m.group(1).upper()
            bus_name = "DBG_UART" if prefix == "DBG" else prefix
            sig = "tx" if m.group(2).upper().startswith("TX") else "rx"
            uart_groups[bus_name][sig] = info
    for bus_name, sigs in sorted(uart_groups.items()):
        nets = [v["net"] for v in sigs.values()]
        buses["uart"].append(
            {
                "name": bus_name,
                "signals": sigs,
                "peers": _peers_for_nets(nets),
            }
        )

    # 4. RMII Ethernet
    rmii_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        m = re.match(
            r"^(?:ETH|RMII)_(TXEN|TX_EN|TXD0|TXD1|RXD0|RXD1|CRSDV|CRS_DV|MDC|MDIO|CLK50|REFCLK)$",
            net,
            re.IGNORECASE,
        )
        if m:
            norm_key = m.group(1).lower().replace("_", "")
            rmii_sigs[norm_key] = info
    if rmii_sigs:
        nets = [v["net"] for v in rmii_sigs.values()]
        buses["rmii"].append(
            {
                "name": "ETH_RMII",
                "signals": rmii_sigs,
                "peers": _peers_for_nets(nets),
            }
        )

    # 5. SDIO (Wi-Fi / SD)
    sdio_groups: dict[str, dict[str, Any]] = collections.defaultdict(dict)
    for net, info in mcu_net_pin.items():
        m = re.match(r"^(WIFI|SD\d*)_(CLK|CMD|D\d|RST_N)$", net, re.IGNORECASE)
        if m:
            prefix = m.group(1).upper()
            bus_name = "WIFI_SDIO" if prefix == "WIFI" else ("SD0" if prefix == "SD" else prefix)
            sdio_groups[bus_name][m.group(2).lower()] = info
    for bus_name, sigs in sorted(sdio_groups.items()):
        nets = [v["net"] for v in sigs.values()]
        buses["sdio"].append(
            {
                "name": bus_name,
                "signals": sigs,
                "peers": _peers_for_nets(nets),
            }
        )

    # 6. PWM Thermal Fan
    fan_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        if net.upper() == "FAN_PWM":
            fan_sigs["pwm"] = info
        elif net.upper() == "FAN_TACH":
            fan_sigs["tach"] = info
    if fan_sigs:
        nets = [v["net"] for v in fan_sigs.values()]
        buses["pwm_fan"].append(
            {
                "name": "COOLING_FAN",
                "nominal_pwm_hz": 25_000,
                "tach_pulses_per_rev": 2,
                "signals": fan_sigs,
                "peers": _peers_for_nets(nets),
            }
        )

    # 7. PCIe
    pcie_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        if net.upper().startswith("PCIE_"):
            pcie_sigs[net.upper()[5:].lower()] = info
    if pcie_sigs:
        nets = [v["net"] for v in pcie_sigs.values()]
        buses["pcie"].append(
            {
                "name": "PCIE0",
                "signals": pcie_sigs,
                "peers": _peers_for_nets(nets),
            }
        )

    # 8. USB
    usb_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        if net.upper().startswith("USB"):
            usb_sigs[net.lower()] = info
    if usb_sigs:
        nets = [v["net"] for v in usb_sigs.values()]
        buses["usb"].append(
            {
                "name": "USB_HOST",
                "signals": usb_sigs,
                "peers": _peers_for_nets(nets),
            }
        )

    # 9. CAN
    can_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        m = re.match(r"^(CAN\d*)_(TX|RX)$", net, re.IGNORECASE)
        if m:
            can_sigs[m.group(2).lower()] = info
    if can_sigs:
        nets = [v["net"] for v in can_sigs.values()]
        buses["can"].append(
            {"name": "CAN0", "signals": can_sigs, "peers": _peers_for_nets(nets)}
        )

    # 10. RS485
    rs485_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        if "485" in net.upper():
            rs485_sigs[net.lower()] = info
    if rs485_sigs:
        nets = [v["net"] for v in rs485_sigs.values()]
        buses["rs485"].append(
            {"name": "RS485_0", "signals": rs485_sigs, "peers": _peers_for_nets(nets)}
        )

    # 11. SWD
    swd_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        if net.upper() in ("SWDIO", "SWCLK", "SWD_IO", "SWD_CLK"):
            swd_sigs[net.lower()] = info
    if swd_sigs:
        nets = [v["net"] for v in swd_sigs.values()]
        buses["swd"].append(
            {"name": "SWD", "signals": swd_sigs, "peers": _peers_for_nets(nets)}
        )

    # 12. DDR
    ddr_sigs: dict[str, Any] = {}
    for net, info in mcu_net_pin.items():
        if net.upper().startswith("DDR_"):
            ddr_sigs[net.lower()] = info
    if ddr_sigs:
        nets = [v["net"] for v in ddr_sigs.values()]
        buses["ddr"].append(
            {"name": "DDR0", "signals": ddr_sigs, "peers": _peers_for_nets(nets)}
        )

    # Map peers attached to extracted I2C buses so display/camera connectors can record control_i2c
    peer_to_i2c: dict[str, str] = {}
    for ib in buses["i2c"]:
        for peer in ib["peers"]:
            if peer["ref"] not in peer_to_i2c:
                peer_to_i2c[peer["ref"]] = ib["name"]

    # 13. HDMI Display Outputs
    hdmi_groups: dict[str, dict[str, Any]] = collections.defaultdict(dict)
    for net, info in mcu_net_pin.items():
        m = re.match(
            r"^HDMI(\d*)_(CLK_P|CLK_N|D\d+_P|D\d+_N|HPD|CEC|DDC_SCL|DDC_SDA)$",
            net,
            re.IGNORECASE,
        )
        if m:
            ch = m.group(1) or "0"
            bus_name = f"HDMI{ch}"
            hdmi_groups[bus_name][m.group(2).lower()] = info

    canonical_hdmi_signals = (
        "clk_p",
        "clk_n",
        "d0_p",
        "d0_n",
        "d1_p",
        "d1_n",
        "d2_p",
        "d2_n",
        "ddc_scl",
        "ddc_sda",
        "hpd",
    )
    for bus_name, sigs in sorted(
        hdmi_groups.items(), key=lambda kv: (int(kv[0][4:]), kv[0])
    ):
        nets = [v["net"] for v in sigs.values()]
        complete_tmds_pairs = [
            lane
            for lane in ("clk", "d0", "d1", "d2")
            if f"{lane}_p" in sigs and f"{lane}_n" in sigs
        ]
        if len(complete_tmds_pairs) == 4:
            signal_coverage = "full_tmds_4lane"
        elif complete_tmds_pairs:
            signal_coverage = f"partial_tmds_{len(complete_tmds_pairs)}lane"
        else:
            signal_coverage = "partial_tmds_incomplete"
        missing_signals = [k for k in canonical_hdmi_signals if k not in sigs]
        buses["hdmi"].append(
            {
                "name": bus_name,
                "signals": sigs,
                "peers": _peers_for_nets(nets),
                "signal_coverage": signal_coverage,
                "missing_signals": missing_signals,
            }
        )

    # 14. MIPI-DSI Display Interfaces
    dsi_groups: dict[str, dict[str, Any]] = collections.defaultdict(dict)
    for net, info in mcu_net_pin.items():
        m = re.match(
            r"^DSI(\d*)_(CLK|CLK_P|CLK_N|D\d+|D\d+_P|D\d+_N|TE|RST_N)$",
            net,
            re.IGNORECASE,
        )
        if m:
            ch = m.group(1) or "0"
            bus_name = f"DSI{ch}"
            dsi_groups[bus_name][m.group(2).lower()] = info
    for bus_name, sigs in sorted(
        dsi_groups.items(), key=lambda kv: (int(kv[0][3:]), kv[0])
    ):
        nets = [v["net"] for v in sigs.values()]
        peers = _peers_for_nets(nets)
        control_i2c = next(
            (peer_to_i2c[p["ref"]] for p in peers if p["ref"] in peer_to_i2c),
            None,
        )
        buses["dsi"].append(
            {
                "name": bus_name,
                "signals": sigs,
                "peers": peers,
                "control_i2c": control_i2c,
            }
        )

    # 15. MIPI-CSI Camera Interfaces
    csi_groups: dict[str, dict[str, Any]] = collections.defaultdict(dict)
    for net, info in mcu_net_pin.items():
        m = re.match(
            r"^CSI(\d*)_(CLK|CLK_P|CLK_N|D\d+|D\d+_P|D\d+_N|RST_N|PWDN)$",
            net,
            re.IGNORECASE,
        )
        if m:
            ch = m.group(1) or "0"
            bus_name = f"CSI{ch}"
            csi_groups[bus_name][m.group(2).lower()] = info
    for bus_name, sigs in sorted(
        csi_groups.items(), key=lambda kv: (int(kv[0][3:]), kv[0])
    ):
        nets = [v["net"] for v in sigs.values()]
        peers = _peers_for_nets(nets)
        control_i2c = next(
            (peer_to_i2c[p["ref"]] for p in peers if p["ref"] in peer_to_i2c),
            None,
        )
        buses["csi"].append(
            {
                "name": bus_name,
                "signals": sigs,
                "peers": peers,
                "control_i2c": control_i2c,
            }
        )

    # Full slave & connector peripheral catalog (non-MCU, non-passive)
    peripherals: list[dict[str, Any]] = []
    for p in sorted(parts, key=lambda x: x["id"]):
        ref = p["id"]
        if ref == mcu_ref:
            continue
        sites = p.get("package", {}).get("sites", [])
        if _is_passive_ref(ref, len(sites)):
            continue
        site_map = {s[0]: (s[1], s[2]) for s in sites}
        prof = _match_slave_profile(p.get("mpn", ""))
        power_nets = sorted(
            {
                net
                for pin, net in p.get("bind", {}).items()
                if site_map.get(pin, ("", ""))[1] == "power"
                or (_parse_rail_millivolts(net) not in (None, 0) and not net.startswith(("PG_", "EN_")))
            }
        )
        mcu_links: list[dict[str, Any]] = []
        for pin, net in sorted(p.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0])):
            if net in mcu_net_pin and not _is_power_or_ground_net(
                net, {t["role"] for t in net_terminals.get(net, [])}
            ):
                mcu_links.append(
                    {
                        "net": net,
                        "device_pin": pin,
                        "device_site": site_map.get(pin, ("", ""))[0],
                        "mcu_pin": mcu_net_pin[net]["mcu_pin"],
                        "mcu_macro": mcu_net_pin[net]["macro_name"],
                    }
                )
        peripherals.append(
            {
                "ref": ref,
                "mpn": p.get("mpn", ""),
                "package_kind": p.get("package", {}).get("kind", ""),
                "category": (
                    "clock"
                    if _is_clock_source(p)
                    else (
                        "connector"
                        if ref.upper().startswith("J")
                        else (
                            "switch"
                            if ref.upper().startswith(("SW", "S"))
                            else (
                                "led"
                                if ref.upper().startswith("D")
                                else (prof["device_class"] if prof else "ic")
                            )
                        )
                    )
                ),
                "total_pins": len(sites),
                "bound_pins": len(p.get("bind", {})),
                "power_rails": power_nets,
                "mcu_links": mcu_links,
                "profile": prof,
            }
        )

    return buses, peripherals


def _run_static_drc(
    design: dict[str, Any],
    schematic: dict[str, Any] | None,
    parts: list[dict[str, Any]],
    part_by_id: dict[str, dict[str, Any]],
    net_terminals: dict[str, list[dict[str, Any]]],
    mcu_ref: str,
    buses: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    """Static pre-codegen hardware checks: pin conflicts, floating peripherals, netlist integrity."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    # 1. Design vs Schematic cross-consistency check
    if schematic is not None:
        sch_nets = schematic.get("schematic", {}).get("nets", {})
        design_net_sets = {
            net: {f"{t['part']}.{t['pin']}" for t in terms}
            for net, terms in net_terminals.items()
        }
        all_nets = sorted(set(design_net_sets) | set(sch_nets))
        for net in all_nets:
            dset = design_net_sets.get(net, set())
            sset = set(sch_nets.get(net, []))
            if dset != sset:
                errors.append(
                    {
                        "code": "design_schematic_mismatch",
                        "net": net,
                        "only_in_design": sorted(dset - sset),
                        "only_in_schematic": sorted(sset - dset),
                        "message": f"Net '{net}' terminal set disagrees between design.json and schematic.json",
                    }
                )
        # Also verify schematic terminals table for duplicate pin -> different net conflicts
        term_seen: dict[str, str] = {}
        for term in schematic.get("terminals", []):
            tid = term.get("id", "")
            tnet = term.get("net", "")
            if not tid or not tnet:
                continue
            if tid in term_seen and term_seen[tid] != tnet:
                errors.append(
                    {
                        "code": "pin_conflict",
                        "terminal": tid,
                        "nets": sorted([term_seen[tid], tnet]),
                        "message": f"Terminal '{tid}' is bound to conflicting nets: {term_seen[tid]} vs {tnet}",
                    }
                )
            term_seen[tid] = tnet

        # Check schematic BOM matches design parts MPNs
        sch_bom = schematic.get("schematic", {}).get("bom", {})
        for ref, mpn in sch_bom.items():
            if ref in part_by_id and part_by_id[ref].get("mpn") != mpn:
                errors.append(
                    {
                        "code": "bom_mpn_mismatch",
                        "part": ref,
                        "design_mpn": part_by_id[ref].get("mpn"),
                        "schematic_mpn": mpn,
                        "message": f"Part '{ref}' MPN disagrees between design.json and schematic.json",
                    }
                )

    # 2. Check AI-EDA reported open / unrouted / conflicting nets
    for open_net in design.get("open", []) or []:
        errors.append(
            {
                "code": "unrouted_open_net",
                "net": str(open_net),
                "message": f"AI-EDA design.json reports unrouted open net '{open_net}'",
            }
        )
    if schematic is not None:
        review = schematic.get("review", {}) or {}
        for cold_net in review.get("cold_open", []) or []:
            errors.append(
                {
                    "code": "schematic_cold_open",
                    "net": str(cold_net),
                    "message": f"AI-EDA schematic.json reports cold-open net '{cold_net}'",
                }
            )
        for conf in review.get("conflicts", []) or []:
            errors.append(
                {
                    "code": "schematic_review_conflict",
                    "detail": conf,
                    "message": f"AI-EDA schematic review reports conflict: {conf}",
                }
            )

    # 3. Check duplicate pin usage / illegal pin references / power-ground shorts on parts
    for p in parts:
        ref = p["id"]
        sites = p.get("package", {}).get("sites", [])
        site_map = {s[0]: (s[1], s[2]) for s in sites}
        seen_pins: set[str] = set()
        for pin, net in p.get("bind", {}).items():
            if pin not in site_map:
                errors.append(
                    {
                        "code": "pin_not_in_package",
                        "part": ref,
                        "pin": pin,
                        "net": net,
                        "message": f"Part '{ref}' binds non-existent package pin '{pin}' to net '{net}'",
                    }
                )
            if pin in seen_pins:
                errors.append(
                    {
                        "code": "pin_conflict",
                        "part": ref,
                        "pin": pin,
                        "message": f"Duplicate binding for '{ref}.{pin}'",
                    }
                )
            seen_pins.add(pin)
            sname, role = site_map.get(pin, ("", ""))
            mv = _parse_rail_millivolts(net)
            if role == "ground" and mv is not None and mv > 0:
                errors.append(
                    {
                        "code": "power_ground_short",
                        "part": ref,
                        "pin": pin,
                        "net": net,
                        "message": f"Ground pin '{ref}.{pin}' ({sname}) shorted to supply rail '{net}'",
                    }
                )
            if role == "power" and mv == 0:
                errors.append(
                    {
                        "code": "power_ground_short",
                        "part": ref,
                        "pin": pin,
                        "net": net,
                        "message": f"Power pin '{ref}.{pin}' ({sname}) shorted to ground '{net}'",
                    }
                )

    # 4. Check MCU signal pin conflicts (a single MCU non-power pin shouldn't be shared by two distinct signals;
    #    and two distinct MCU pins shouldn't drive the same non-power signal net as outputs)
    mcu_part = part_by_id[mcu_ref]
    mcu_sites = {s[0]: (s[1], s[2]) for s in mcu_part["package"]["sites"]}
    mcu_net_pins: dict[str, list[str]] = collections.defaultdict(list)
    for pin, net in mcu_part.get("bind", {}).items():
        mcu_net_pins[net].append(pin)
    for net, pins in sorted(mcu_net_pins.items()):
        roles = {t["role"] for t in net_terminals.get(net, [])}
        if len(pins) > 1 and not _is_power_or_ground_net(net, roles):
            errors.append(
                {
                    "code": "pin_conflict",
                    "part": mcu_ref,
                    "net": net,
                    "pins": sorted(pins, key=_pin_sort_key),
                    "message": f"Signal net '{net}' is shorted across multiple MCU pins: {pins}",
                }
            )

    # 5. Multi-driver output contention + single-endpoint dangling nets
    for net, terms in sorted(net_terminals.items()):
        roles = {t["role"] for t in terms}
        is_pwr = _is_power_or_ground_net(net, roles)
        if len(terms) < 2:
            errors.append(
                {
                    "code": "dangling_net",
                    "net": net,
                    "terminals": [f"{t['part']}.{t['pin']}" for t in terms],
                    "message": f"Floating single-endpoint net '{net}' connected only to {terms[0]['part']}.{terms[0]['pin']}",
                }
            )
        if not is_pwr:
            outputs = [t for t in terms if t["role"] == "output"]
            if len(outputs) > 1:
                errors.append(
                    {
                        "code": "multi_driver_contention",
                        "net": net,
                        "drivers": [f"{t['part']}.{t['pin']}({t['site_name']})" for t in outputs],
                        "message": f"Signal net '{net}' has multiple push-pull output drivers",
                    }
                )

    # 6. Floating required pins on active ICs and oscillators (power/ground/input/output left unbound)
    for p in parts:
        ref = p["id"]
        if not ref.upper().startswith(("U", "Y")):
            continue
        bound = p.get("bind", {})
        for pin, sname, role, *_rest in p.get("package", {}).get("sites", []):
            if pin in bound:
                continue
            if role in ("power", "ground", "input", "output", "source"):
                errors.append(
                    {
                        "code": "floating_peripheral_pin",
                        "part": ref,
                        "mpn": p.get("mpn", ""),
                        "pin": pin,
                        "site_name": sname,
                        "role": role,
                        "message": f"Active component '{ref}' ({p.get('mpn','')}) required {role} pin {pin} ({sname}) is floating/unbound",
                    }
                )

    # 7. Incomplete bus wiring checks
    for i2c in buses["i2c"]:
        if "sda" not in i2c["signals"] or "scl" not in i2c["signals"]:
            errors.append(
                {
                    "code": "incomplete_bus",
                    "bus": i2c["name"],
                    "bus_type": "i2c",
                    "present_signals": sorted(i2c["signals"]),
                    "message": f"I2C bus '{i2c['name']}' is missing required SDA or SCL signal on MCU",
                }
            )
        for peer in i2c["peers"]:
            sig_names = {s["net"].upper() for s in peer["connected_signals"]}
            has_sda = any("SDA" in s for s in sig_names)
            has_scl = any("SCL" in s for s in sig_names)
            if has_sda != has_scl:
                item = {
                    "code": "partial_i2c_peer",
                    "bus": i2c["name"],
                    "peer": peer["ref"],
                    "mpn": peer["mpn"],
                    "connected_signals": sorted(sig_names),
                    "message": f"Peer '{peer['ref']}' on {i2c['name']} connects only {sorted(sig_names)} (missing companion SDA/SCL)",
                }
                if peer["is_connector"]:
                    warnings.append(item)
                else:
                    errors.append(item)

    for spi in buses["spi"]:
        missing = [k for k in ("sclk", "mosi", "miso", "cs") if k not in spi["signals"]]
        if missing:
            errors.append(
                {
                    "code": "incomplete_bus",
                    "bus": spi["name"],
                    "bus_type": "spi",
                    "missing_signals": missing,
                    "message": f"SPI bus '{spi['name']}' is missing signals: {missing}",
                }
            )

    for uart in buses["uart"]:
        missing = [k for k in ("tx", "rx") if k not in uart["signals"]]
        if missing:
            errors.append(
                {
                    "code": "incomplete_bus",
                    "bus": uart["name"],
                    "bus_type": "uart",
                    "missing_signals": missing,
                    "message": f"UART '{uart['name']}' is missing signals: {missing}",
                }
            )

    for rmii in buses["rmii"]:
        req = ("txen", "txd0", "txd1", "rxd0", "rxd1", "crsdv", "mdc", "mdio")
        missing = [k for k in req if k not in rmii["signals"]]
        if missing:
            errors.append(
                {
                    "code": "incomplete_bus",
                    "bus": rmii["name"],
                    "bus_type": "rmii",
                    "missing_signals": missing,
                    "message": f"RMII bus '{rmii['name']}' is missing signals: {missing}",
                }
            )

    return {
        "ok": len(errors) == 0,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "errors": errors,
        "warnings": warnings,
    }


def extract_contract(
    design_path: str | Path,
    schematic_path: str | Path | None = None,
    mcu_ref: str | None = None,
    output_path: str | Path | None = None,
    thermal_budget_path: str | Path | None = None,
) -> dict[str, Any]:
    """Extract a SHA256-sealed HardwareContract/1 JSON from AI-EDA design + schematic files."""
    d_path = Path(design_path).resolve()
    if not d_path.is_file():
        raise FileNotFoundError(f"design.json not found: {d_path}")

    s_path: Path | None = None
    if schematic_path:
        s_path = Path(schematic_path).resolve()
        if not s_path.is_file():
            raise FileNotFoundError(f"schematic.json not found: {s_path}")
    else:
        sibling = d_path.parent / "schematic.json"
        if sibling.is_file():
            s_path = sibling

    design_sha256 = sha256_file(d_path)
    schematic_sha256 = sha256_file(s_path) if s_path else None

    # Optional sibling thermal_power_budget.json ingestion with strict SHA256 lock
    tb_path: Path | None = None
    tb_sha256: str | None = None
    thermal_profiles: dict[str, Any] | None = None
    if thermal_budget_path is not None:
        if str(thermal_budget_path).strip():
            tb_path = Path(thermal_budget_path).resolve()
            if not tb_path.is_file():
                raise FileNotFoundError(f"thermal_power_budget.json not found: {tb_path}")
    else:
        sibling_tb = d_path.parent / "thermal_power_budget.json"
        if sibling_tb.is_file():
            tb_path = sibling_tb

    if tb_path is not None:
        tb_bytes = tb_path.read_bytes()
        tb_sha256 = sha256_bytes(tb_bytes)
        tb_data = json.loads(tb_bytes.decode("utf-8"))
        b_dsha = str(tb_data.get("source_design_sha256") or "")
        if b_dsha != design_sha256:
            raise ValueError(
                f"Thermal power budget design SHA256 mismatch: budget expects {b_dsha[:12]}..., "
                f"design.json is {design_sha256[:12]}..."
            )
        b_ssha = tb_data.get("source_schematic_sha256")
        if schematic_sha256 and b_ssha and str(b_ssha) != schematic_sha256:
            raise ValueError(
                f"Thermal power budget schematic SHA256 mismatch: budget expects {str(b_ssha)[:12]}..., "
                f"schematic.json is {schematic_sha256[:12]}..."
            )
        thermal_profiles = {
            "schema": tb_data.get("schema"),
            "ambient_max_c": tb_data.get("ambient_max_c"),
            "total_nominal_power_w": tb_data.get("total_nominal_power_w"),
            "total_peak_power_w": tb_data.get("total_peak_power_w"),
            "primary_sources": tb_data.get("primary_thermal_sources") or [],
            "sku_cooling_profiles": tb_data.get("sku_cooling_profiles") or {},
        }

    design = json.loads(d_path.read_text(encoding="utf-8"))
    schematic = json.loads(s_path.read_text(encoding="utf-8")) if s_path else None

    board = design.get("board", {})
    parts: list[dict[str, Any]] = board.get("parts", [])
    if not parts:
        raise ValueError(f"No parts found in board.parts of {d_path}")

    part_by_id = {p["id"]: p for p in parts}

    # Build authoritative net -> terminal list from design.json
    net_terminals: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for p in parts:
        site_map = {s[0]: (s[1], s[2]) for s in p.get("package", {}).get("sites", [])}
        for pin, net in sorted(p.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0])):
            sname, role = site_map.get(pin, ("", "unknown"))
            net_terminals[net].append(
                {
                    "part": p["id"],
                    "mpn": p.get("mpn", ""),
                    "pin": pin,
                    "site_name": sname,
                    "role": role,
                }
            )

    mcu_part = _select_primary_mcu(parts, mcu_ref=mcu_ref)
    mcu_id = mcu_part["id"]
    mcu_sites = {s[0]: (s[1], s[2]) for s in mcu_part["package"]["sites"]}
    arch_info = _infer_controller_arch(mcu_part.get("mpn", ""))

    mcu_net_to_pins: dict[str, list[str]] = collections.defaultdict(list)
    mcu_pins: list[dict[str, Any]] = []
    for pin, net in sorted(mcu_part.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0])):
        mcu_net_to_pins[net].append(pin)

    for pin, net in sorted(mcu_part.get("bind", {}).items(), key=lambda kv: _pin_sort_key(kv[0])):
        sname, role = mcu_sites.get(pin, ("", "unknown"))
        sig_class = _classify_signal(net, sname, role)
        direct_peers = [
            {
                "part": t["part"],
                "mpn": t["mpn"],
                "pin": t["pin"],
                "site_name": t["site_name"],
                "role": t["role"],
            }
            for t in net_terminals.get(net, [])
            if t["part"] != mcu_id
        ]
        series_peers = (
            []
            if sig_class in ("power", "ground")
            else _trace_series_peers(net, part_by_id, net_terminals, mcu_id)
        )
        macro_base = f"BOARD_PIN_{sanitize_c_ident(net)}"
        if len(mcu_net_to_pins[net]) > 1:
            macro_name = f"{macro_base}_P{sanitize_c_ident(pin)}"
        else:
            macro_name = macro_base
        mcu_pins.append(
            {
                "pin": pin,
                "pin_num": _pin_numeric(pin),
                "site_name": sname,
                "role": role,
                "net": net,
                "signal_class": sig_class,
                "macro_name": macro_name,
                "direct_peers": direct_peers,
                "series_peers": series_peers,
            }
        )

    power_rails, power_seq_signals = _extract_power_rails(
        parts, part_by_id, net_terminals, mcu_id, mcu_net_to_pins
    )
    clocks = _extract_clocks(parts, net_terminals, mcu_id)
    buses, peripherals = _extract_buses_and_peripherals(parts, part_by_id, net_terminals, mcu_id)
    static_checks = _run_static_drc(
        design, schematic, parts, part_by_id, net_terminals, mcu_id, buses
    )

    board_name = d_path.parent.name
    sch_binding = schematic.get("binding", {}) if schematic else {}
    sch_review = schematic.get("review", {}) if schematic else {}

    contract: dict[str, Any] = {
        "schema": CONTRACT_SCHEMA,
        "board_name": board_name,
        "source_evidence": {
            "design_file": d_path.name,
            "design_path": str(d_path),
            "design_sha256": design_sha256,
            "design_key": design.get("key"),
            "schematic_file": s_path.name if s_path else None,
            "schematic_path": str(s_path) if s_path else None,
            "schematic_sha256": schematic_sha256,
            "thermal_budget_file": tb_path.name if tb_path else None,
            "thermal_budget_sha256": tb_sha256,
            "schematic_internal_sha256": sch_binding.get("schematic_sha256"),
            "routes_sha256": sch_review.get("routes_sha256"),
            "schematic_binding_status": sch_binding.get("binding"),
            "route_state": sch_review.get("route_state"),
            "board_size_um": board.get("size"),
            "layer_count": len(board.get("copper", [])),
            "total_parts": len(parts),
            "total_nets": len(net_terminals),
            "routed_nets": len(design.get("routes", [])),
        },
        "mcu": {
            "ref": mcu_id,
            "mpn": mcu_part.get("mpn", ""),
            "package_kind": mcu_part.get("package", {}).get("kind", ""),
            "arch_hint": arch_info,
            "total_pins": len(mcu_part.get("package", {}).get("sites", [])),
            "bound_pins": len(mcu_part.get("bind", {})),
            "nc_pins": len(mcu_part.get("package", {}).get("sites", []))
            - len(mcu_part.get("bind", {})),
            "pins": mcu_pins,
        },
        "power_rails": power_rails,
        "power_sequence_signals": power_seq_signals,
        "clocks": clocks,
        "buses": buses,
        "peripherals": peripherals,
        "thermal_profiles": thermal_profiles,
        "static_checks": static_checks,
    }
    contract["contract_sha256"] = compute_contract_sha256(contract)

    if output_path is not None:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(
            json.dumps(contract, indent=2, ensure_ascii=False, sort_keys=False) + "\n",
            encoding="utf-8",
        )

    return contract


def summarize_contract(contract: dict[str, Any]) -> dict[str, Any]:
    """Concise structured summary suitable for default MCP responses."""
    mcu = contract["mcu"]
    src = contract["source_evidence"]
    buses_summary = {
        btype: [
            {
                "name": b["name"],
                "signals": {k: v["mcu_pin"] for k, v in b["signals"].items()},
                "peers": [f"{p['ref']}({p['mpn']})" for p in b["peers"]],
            }
            for b in blist
        ]
        for btype, blist in contract["buses"].items()
        if blist
    }
    return {
        "schema": contract["schema"],
        "board_name": contract["board_name"],
        "contract_sha256": contract["contract_sha256"],
        "mcu": {
            "ref": mcu["ref"],
            "mpn": mcu["mpn"],
            "package_kind": mcu["package_kind"],
            "arch": mcu["arch_hint"]["arch"],
            "bound_pins": mcu["bound_pins"],
            "total_pins": mcu["total_pins"],
        },
        "board_stats": {
            "layers": src["layer_count"],
            "parts": src["total_parts"],
            "nets": src["total_nets"],
            "routed_nets": src["routed_nets"],
            "route_state": src["route_state"],
        },
        "power_rails": [
            {
                "net": r["net"],
                "nominal_mv": r["nominal_mv"],
                "regulators": [reg["ref"] for reg in r["regulators"]],
            }
            for r in contract["power_rails"]
        ],
        "clocks": [
            {
                "ref": c["ref"],
                "net": c["net"],
                "frequency_hz": c["frequency_hz"],
                "mcu_pins": c["mcu_pins"],
                "is_primary": c["is_primary"],
            }
            for c in contract["clocks"]
        ],
        "buses": buses_summary,
        "static_checks": contract["static_checks"],
    }
