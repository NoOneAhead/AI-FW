"""Contract-Locked Firmware, Device Tree (.dts), and VHIL Harness Generator.

Generates all embedded firmware artifacts strictly from a SHA256-verified
`HardwareContract/1` JSON:
  - include/board_contract.h  (SHA256-locked pin/clock/rail/peripheral contract)
  - include/board_hal.h       (strong-typed `board_pin_t` HAL preventing raw int pins)
  - include/power_seq.h + src/power_seq.c
  - include/thermal_fan.h + src/thermal_fan.c
  - include/peripherals.h + src/peripherals.c
  - include/board_firmware.h + src/main.c
  - dts/<board_name>.dts
  - vhil/vhil_hal.h + vhil/vhil_hal.c + vhil/vhil_runner.c
  - CMakeLists.txt
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .contract import (
    CONTRACT_SCHEMA,
    sanitize_c_ident,
    sha256_bytes,
    verify_contract_hash,
)
from .cortex_m import (
    FACTORY_TEST_C,
    FACTORY_TEST_H,
    MCU_BSP_H,
    cortex_m_target_spec,
    is_cortex_m_contract,
    render_linker_ld,
    render_mcu_bsp_c,
    render_openocd_cfg,
    render_startup_cortex_m_s,
    render_zephyr_overlay,
)


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", name.lower()).strip("-") or "board"


def _bus_dts_label(prefix: str, bus_name: str, fallback_idx: int) -> str:
    ident = sanitize_c_ident(bus_name).lower()
    if re.fullmatch(rf"{re.escape(prefix)}\d+", ident):
        return ident
    return f"{prefix}{fallback_idx}"


def _ordered_bus_pins(signals: dict[str, Any], preferred_order: tuple[str, ...]) -> list[str]:
    seen: set[str] = set()
    ordered_keys: list[str] = []
    for k in preferred_order:
        if k in signals:
            ordered_keys.append(k)
            seen.add(k)
    for k in sorted(signals):
        if k not in seen:
            ordered_keys.append(k)
    return [
        str(signals[k]["mcu_pin"])
        for k in ordered_keys
        if signals[k].get("mcu_pin_num") is not None
    ]


def _contract_index(contract: dict[str, Any]) -> dict[str, Any]:
    """Build quick lookup tables from a verified HardwareContract/1."""
    mcu = contract["mcu"]
    pins_by_net: dict[str, dict[str, Any]] = {}
    pins_by_macro: dict[str, dict[str, Any]] = {}
    for p in mcu["pins"]:
        pins_by_macro[p["macro_name"]] = p
        if p["net"] not in pins_by_net:
            pins_by_net[p["net"]] = p

    rails_by_net = {r["net"]: r for r in contract.get("power_rails", [])}
    clocks = contract.get("clocks", [])
    primary_clk = next((c for c in clocks if c.get("is_primary")), clocks[0] if clocks else None)
    eth_clk = next(
        (c for c in clocks if "ETH" in c.get("net", "").upper() or c.get("frequency_hz") == 50_000_000),
        None,
    )

    buses = contract.get("buses", {})
    i2c_bus = (buses.get("i2c") or [None])[0]
    rtc_peer = None
    if i2c_bus:
        for peer in i2c_bus.get("peers", []):
            prof = peer.get("profile") or {}
            if prof.get("device_class") == "i2c_rtc":
                rtc_peer = peer
                break

    eeprom_bus = None
    eeprom_peer = None
    for sb in buses.get("spi", []):
        for peer in sb.get("peers", []):
            prof = peer.get("profile") or {}
            if prof.get("device_class") == "spi_nor_flash":
                eeprom_bus = sb
                eeprom_peer = peer
                break
        if eeprom_bus:
            break

    eth_bus = (buses.get("rmii") or [None])[0]
    eth_peer = None
    if eth_bus:
        for peer in eth_bus.get("peers", []):
            prof = peer.get("profile") or {}
            if prof.get("device_class") == "ethernet_phy":
                eth_peer = peer
                break

    fan_bus = (buses.get("pwm_fan") or [None])[0]
    pcie_bus = (buses.get("pcie") or [None])[0]
    hdmi_buses = buses.get("hdmi") or []
    dsi_buses = buses.get("dsi") or []
    csi_buses = buses.get("csi") or []
    wifi_bus = next((b for b in buses.get("sdio", []) if "WIFI" in b["name"].upper()), None)
    sd_bus = next((b for b in buses.get("sdio", []) if "WIFI" not in b["name"].upper()), None)
    uart0_bus = next((b for b in buses.get("uart", []) if b["name"].upper() == "UART0"), None)
    dbg_uart_bus = next((b for b in buses.get("uart", []) if "DBG" in b["name"].upper()), None)
    if dbg_uart_bus is None and buses.get("uart"):
        dbg_uart_bus = buses["uart"][0]

    return {
        "pins_by_net": pins_by_net,
        "pins_by_macro": pins_by_macro,
        "rails_by_net": rails_by_net,
        "clocks": clocks,
        "primary_clk": primary_clk,
        "eth_clk": eth_clk,
        "i2c_bus": i2c_bus,
        "rtc_peer": rtc_peer,
        "eeprom_bus": eeprom_bus,
        "eeprom_peer": eeprom_peer,
        "eth_bus": eth_bus,
        "eth_peer": eth_peer,
        "fan_bus": fan_bus,
        "pcie_bus": pcie_bus,
        "hdmi_buses": hdmi_buses,
        "dsi_buses": dsi_buses,
        "csi_buses": csi_buses,
        "wifi_bus": wifi_bus,
        "sd_bus": sd_bus,
        "uart0_bus": uart0_bus,
        "dbg_uart_bus": dbg_uart_bus,
    }


def render_board_contract_h(contract: dict[str, Any]) -> str:
    """Render the SHA256-locked read-only `board_contract.h`."""
    idx = _contract_index(contract)
    mcu = contract["mcu"]
    src = contract["source_evidence"]
    sha = contract["contract_sha256"]
    sha_hi64 = f"0x{sha[:16].upper()}ULL"
    sha_lo64 = f"0x{sha[16:32].upper()}ULL"

    lines: list[str] = [
        "/*",
        " * AUTO-GENERATED BY AI-FW — DO NOT EDIT MANUALLY.",
        " * READ-ONLY HARDWARE TRUTH CONTRACT HEADER.",
        f" * Schema          : {contract['schema']}",
        f" * Board           : {contract['board_name']}",
        f" * Primary MCU     : {mcu['ref']} ({mcu['mpn']}, {mcu['package_kind']})",
        f" * Contract SHA256 : {sha}",
        f" * Design SHA256   : {src['design_sha256']}",
        f" * Schematic SHA256: {src.get('schematic_sha256') or 'NONE'}",
        " */",
        "",
        "#ifndef AIFW_BOARD_CONTRACT_H",
        "#define AIFW_BOARD_CONTRACT_H",
        "",
        "#include <stdint.h>",
        "#include <stdbool.h>",
        "",
        f'#define BOARD_CONTRACT_SCHEMA      "{contract["schema"]}"',
        f'#define BOARD_CONTRACT_NAME        "{contract["board_name"]}"',
        f'#define BOARD_MCU_REF              "{mcu["ref"]}"',
        f'#define BOARD_MCU_MPN              "{mcu["mpn"]}"',
        f'#define BOARD_MCU_ARCH             "{mcu["arch_hint"]["arch"]}"',
        f'#define BOARD_CONTRACT_SHA256      "{sha}"',
        f'#define BOARD_DESIGN_SHA256        "{src["design_sha256"]}"',
        f'#define BOARD_SCHEMATIC_SHA256     "{src.get("schematic_sha256") or ""}"',
        f"#define BOARD_CONTRACT_SHA256_HI64 {sha_hi64}",
        f"#define BOARD_CONTRACT_SHA256_LO64 {sha_lo64}",
        "",
        f"#define BOARD_MCU_TOTAL_PINS       {mcu['total_pins']}U",
        f"#define BOARD_MCU_BOUND_PINS       {mcu['bound_pins']}U",
        f"#define BOARD_LAYER_COUNT          {src['layer_count']}U",
        f"#define BOARD_ROUTED_NET_COUNT     {src['routed_nets']}U",
        "",
        "/* Strong-typed pin handle: prevents passing raw integer literals to HAL APIs. */",
        "typedef struct {",
        "    uint16_t raw;",
        "} board_pin_t;",
        "",
        "#define BOARD_MAKE_PIN_(num_) ((board_pin_t){ (uint16_t)(num_) })",
        "",
        "/* ================= MCU Physical Pin Bindings (Contract Truth) ================= */",
    ]

    signal_macros: list[tuple[str, int, str, str]] = []
    for p in mcu["pins"]:
        if p["pin_num"] is None:
            continue
        macro = p["macro_name"]
        num = p["pin_num"]
        net = p["net"]
        role = p["role"]
        lines.append(
            f"#define {macro:<32s} {num:>3d}U  /* net={net} site={p['site_name']} role={role} */"
        )
        signal_macros.append((macro, num, net, role))

    lines.append("")
    lines.append("/* Strong-typed signal handles for business firmware (only source of board_pin_t). */")
    for macro, _num, net, _role in signal_macros:
        sig_macro = macro.replace("BOARD_PIN_", "BOARD_SIG_", 1)
        lines.append(f"#define {sig_macro:<32s} BOARD_MAKE_PIN_({macro})")

    # Canonical aliases for firmware subsystems so drivers adapt across boards
    lines.append("")
    lines.append("/* ================= Power Rails (Nominal Millivolts) ================= */")
    for r in contract.get("power_rails", []):
        mv = r["nominal_mv"] if r["nominal_mv"] is not None else 0
        lines.append(f"#define {r['macro_name']:<32s} {mv}U  /* net={r['net']} kind={r['kind']} */")

    lines.append("")
    lines.append("/* ================= Clock Tree (Hz) ================= */")
    for c in idx["clocks"]:
        hz = c["frequency_hz"] or 0
        lines.append(f"#define {c['macro_name']:<32s} {hz}UL  /* ref={c['ref']} mpn={c['mpn']} */")
    primary_hz = (idx["primary_clk"]["frequency_hz"] if idx["primary_clk"] else None) or 0
    lines.append(f"#define {'BOARD_PRIMARY_CLK_HZ':<32s} {primary_hz}UL")
    if idx["eth_clk"] and idx["eth_clk"].get("frequency_hz"):
        lines.append(f"#define {'BOARD_ETH_REFCLK_HZ':<32s} {idx['eth_clk']['frequency_hz']}UL")

    # Feature capability macros + canonical role bindings
    pbn = idx["pins_by_net"]
    has_pg_3v3 = "PG_3V3" in pbn
    has_en_1v8 = "EN_1V8" in pbn
    has_pg_1v1 = "PG_1V1" in pbn
    has_pwr_btn = "PWR_BTN_N" in pbn
    has_led_act = "LED_ACT_SIG" in pbn
    has_pcie_rst = "PCIE_PERST_N" in pbn
    has_wifi_rst = "WIFI_RST_N" in pbn
    has_power_seq = int(has_pg_3v3 and has_en_1v8 and has_pg_1v1)

    has_fan = int(
        idx["fan_bus"] is not None
        and "pwm" in idx["fan_bus"]["signals"]
        and "tach" in idx["fan_bus"]["signals"]
    )
    has_rtc = int(idx["i2c_bus"] is not None and idx["rtc_peer"] is not None)
    has_eeprom = int(idx["eeprom_bus"] is not None and idx["eeprom_peer"] is not None)
    has_eth_phy = int(idx["eth_bus"] is not None and idx["eth_peer"] is not None)
    has_uart0 = int(idx["uart0_bus"] is not None)
    has_dbg_uart = int(idx["dbg_uart_bus"] is not None)
    has_hdmi = int(len(idx["hdmi_buses"]) > 0)
    has_dsi = int(len(idx["dsi_buses"]) > 0)
    has_csi = int(len(idx["csi_buses"]) > 0)
    buses_all = contract.get("buses", {})
    has_can = int(len(buses_all.get("can") or []) > 0)
    has_rs485 = int(len(buses_all.get("rs485") or []) > 0)
    has_swd = int(len(buses_all.get("swd") or []) > 0)
    is_cm = is_cortex_m_contract(contract)
    status_led_pin = next(
        (p for p in mcu["pins"] if p.get("signal_class") == "led" and p.get("pin_num") is not None),
        None,
    )
    has_status_led = int(status_led_pin is not None)
    supply_rail_count = sum(1 for r in contract.get("power_rails", []) if r.get("kind") == "supply")
    active_bus_count = sum(len(v) for v in buses_all.values())

    lines.extend(
        [
            "",
            "/* ================= Subsystem Feature Presence Flags ================= */",
            f"#define BOARD_POWER_RAIL_COUNT     {supply_rail_count}U",
            f"#define BOARD_ACTIVE_BUS_COUNT     {active_bus_count}U",
            f"#define BOARD_HAS_POWER_SEQ        {has_power_seq}",
            f"#define BOARD_HAS_PG_3V3           {int(has_pg_3v3)}",
            f"#define BOARD_HAS_EN_1V8           {int(has_en_1v8)}",
            f"#define BOARD_HAS_PG_1V1           {int(has_pg_1v1)}",
            f"#define BOARD_HAS_PWR_BTN          {int(has_pwr_btn)}",
            f"#define BOARD_HAS_LED_ACT          {int(has_led_act)}",
            f"#define BOARD_HAS_STATUS_LED       {has_status_led}",
            f"#define BOARD_HAS_PCIE_PERST       {int(has_pcie_rst)}",
            f"#define BOARD_HAS_WIFI_RST         {int(has_wifi_rst)}",
            f"#define BOARD_HAS_FAN              {has_fan}",
            f"#define BOARD_HAS_RTC              {has_rtc}",
            f"#define BOARD_HAS_EEPROM           {has_eeprom}",
            f"#define BOARD_HAS_ETH_PHY          {has_eth_phy}",
            f"#define BOARD_HAS_UART0            {has_uart0}",
            f"#define BOARD_HAS_DBG_UART         {has_dbg_uart}",
            f"#define BOARD_HAS_HDMI             {has_hdmi}",
            f"#define BOARD_HAS_DSI              {has_dsi}",
            f"#define BOARD_HAS_CSI              {has_csi}",
            f"#define BOARD_HAS_CAN              {has_can}",
            f"#define BOARD_HAS_RS485            {has_rs485}",
            f"#define BOARD_HAS_SWD              {has_swd}",
            f"#define BOARD_HAS_IWDG             {int(is_cm)}",
            "",
            "/* ================= Bus & Peripheral Protocol Constants ================= */",
            "#define BOARD_I2C_BUS_RTC          1U",
            "#define BOARD_SPI_BUS_EEPROM       0U",
            "#define BOARD_UART_ID_UART0        0U",
            "#define BOARD_UART_ID_DBG          1U",
            "#define BOARD_UART_DEFAULT_BAUD    115200UL",
        ]
    )

    if status_led_pin is not None:
        lines.append(
            f"#define BOARD_ROLE_STATUS_LED      {status_led_pin['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}"
        )

    if is_cm:
        cm_spec = cortex_m_target_spec(contract)
        lines.extend(
            [
                f"#define BOARD_FLASH_ORIGIN         0x{cm_spec['flash_origin']:08X}UL",
                f"#define BOARD_FLASH_SIZE_BYTES     {cm_spec['flash_bytes']}UL",
                f"#define BOARD_RAM_ORIGIN           0x{cm_spec['ram_origin']:08X}UL",
                f"#define BOARD_RAM_SIZE_BYTES       {cm_spec['ram_bytes']}UL",
            ]
        )

    if has_fan:
        fb = idx["fan_bus"]
        tp = contract.get("thermal_profiles") or {}
        skus = tp.get("sku_cooling_profiles") or {}
        passive_cfg = skus.get("SKU_B_PASSIVE_CNC_ARMOR") or {}
        soft_mc = int(passive_cfg.get("dvfs_soft_throttle_c", 75)) * 1000
        crit_mc = int(passive_cfg.get("critical_throttle_c", 85)) * 1000
        lines.extend(
            [
                f"#define BOARD_FAN_PWM_FREQ_HZ      {fb['nominal_pwm_hz']}UL",
                f"#define BOARD_FAN_TACH_PPR         {fb['tach_pulses_per_rev']}U",
                f"#define BOARD_ROLE_FAN_PWM         {fb['signals']['pwm']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
                f"#define BOARD_ROLE_FAN_TACH        {fb['signals']['tach']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
                "#define BOARD_THERMAL_PROFILE_ACTIVE_PWM     0U",
                "#define BOARD_THERMAL_PROFILE_PASSIVE_ARMOR  1U",
                "#ifndef BOARD_THERMAL_PROFILE_DEFAULT",
                "#define BOARD_THERMAL_PROFILE_DEFAULT        BOARD_THERMAL_PROFILE_ACTIVE_PWM",
                "#endif",
                f"#define BOARD_THERMAL_PASSIVE_SOFT_MC        {soft_mc}",
                f"#define BOARD_THERMAL_CRITICAL_MC            {crit_mc}",
            ]
        )

    if has_rtc:
        prof = idx["rtc_peer"]["profile"]
        ib = idx["i2c_bus"]
        lines.extend(
            [
                f"#define BOARD_RTC_I2C_ADDR         0x{prof['i2c_addr_7bit']:02X}U",
                f"#define BOARD_RTC_REG_CTRL1        0x{prof['reg_ctrl1']:02X}U",
                f"#define BOARD_RTC_REG_CTRL2        0x{prof['reg_ctrl2']:02X}U",
                f"#define BOARD_RTC_REG_RAM          0x{prof['reg_ram']:02X}U",
                f"#define BOARD_RTC_REG_SECONDS      0x{prof['reg_seconds']:02X}U",
                f"#define BOARD_ROLE_RTC_SDA         {ib['signals']['sda']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
                f"#define BOARD_ROLE_RTC_SCL         {ib['signals']['scl']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
            ]
        )
        if "irq" in ib["signals"]:
            lines.append(
                f"#define BOARD_ROLE_RTC_INT         {ib['signals']['irq']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}"
            )
            lines.append("#define BOARD_HAS_RTC_INT          1")
        else:
            lines.append("#define BOARD_HAS_RTC_INT          0")

    if has_eeprom:
        prof = idx["eeprom_peer"]["profile"]
        eb = idx["eeprom_bus"]
        lines.extend(
            [
                f"#define BOARD_EEPROM_JEDEC_ID      0x{prof['jedec_id']:06X}UL",
                f"#define BOARD_EEPROM_SIZE_BYTES    {prof['capacity_bytes']}UL",
                f"#define BOARD_ROLE_EEPROM_CS       {eb['signals']['cs']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
                f"#define BOARD_ROLE_EEPROM_CLK      {eb['signals']['sclk']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
                f"#define BOARD_ROLE_EEPROM_MOSI     {eb['signals']['mosi']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
                f"#define BOARD_ROLE_EEPROM_MISO     {eb['signals']['miso']['macro_name'].replace('BOARD_PIN_', 'BOARD_SIG_', 1)}",
            ]
        )

    if has_eth_phy:
        prof = idx["eth_peer"]["profile"]
        lines.extend(
            [
                f"#define BOARD_ETH_PHY_ADDR         0x{prof['mdio_addr']:02X}U",
                f"#define BOARD_ETH_PHY_ID1          0x{prof['phy_id1']:04X}U",
                f"#define BOARD_ETH_PHY_ID2          0x{prof['phy_id2']:04X}U",
                f"#define BOARD_ETH_PHY_ID2_MASK     0x{prof['phy_id2_mask']:04X}U",
            ]
        )

    # Compile-time _Static_assert sanity checks
    lines.extend(
        [
            "",
            "/* ================= Compile-Time Contract Assertions ================= */",
            "_Static_assert(BOARD_MCU_BOUND_PINS > 0U, \"Board contract has zero bound MCU pins\");",
            "_Static_assert(BOARD_MCU_BOUND_PINS <= BOARD_MCU_TOTAL_PINS, \"Bound pins exceed package\");",
        ]
    )
    if has_power_seq:
        lines.extend(
            [
                "_Static_assert(BOARD_PIN_PG_3V3 != BOARD_PIN_EN_1V8, \"Power-seq pin collision\");",
                "_Static_assert(BOARD_PIN_PG_3V3 != BOARD_PIN_PG_1V1, \"Power-seq pin collision\");",
                "_Static_assert(BOARD_PIN_EN_1V8 != BOARD_PIN_PG_1V1, \"Power-seq pin collision\");",
            ]
        )
    if has_fan:
        lines.append(
            "_Static_assert(BOARD_PIN_FAN_PWM != BOARD_PIN_FAN_TACH, \"Fan PWM/TACH pin collision\");"
        )
    if has_rtc:
        lines.append(
            "_Static_assert(BOARD_PIN_I2C1_SDA != BOARD_PIN_I2C1_SCL, \"I2C1 SDA/SCL pin collision\");"
            if "I2C1_SDA" in pbn and "I2C1_SCL" in pbn
            else "/* I2C pins verified dynamically by contract DRC */"
        )

    lines.extend(["", "#endif /* AIFW_BOARD_CONTRACT_H */", ""])
    return "\n".join(lines)


def render_dts(contract: dict[str, Any]) -> str:
    """Render a contract-locked Linux Device Tree Source (.dts) file."""
    idx = _contract_index(contract)
    mcu = contract["mcu"]
    src = contract["source_evidence"]
    board_slug = _slug(contract["board_name"])
    dt_compat = mcu["arch_hint"]["dt_compatible"]
    sha = contract["contract_sha256"]

    lines: list[str] = [
        "/dts-v1/;",
        "/*",
        " * AUTO-GENERATED BY AI-FW — DO NOT EDIT MANUALLY.",
        f" * Board           : {contract['board_name']}",
        f" * Primary MCU     : {mcu['ref']} ({mcu['mpn']})",
        f" * Contract SHA256 : {sha}",
        " */",
        "",
        "/ {",
        f'    model = "{contract["board_name"]} ({mcu["mpn"]})";',
        f'    compatible = "aifw,{board_slug}", "{dt_compat}";',
        "    #address-cells = <1>;",
        "    #size-cells = <1>;",
        "",
        f'    aifw,contract-schema = "{contract["schema"]}";',
        f'    aifw,contract-sha256 = "{sha}";',
        f'    aifw,design-sha256 = "{src["design_sha256"]}";',
        f'    aifw,schematic-sha256 = "{src.get("schematic_sha256") or ""}";',
        f'    aifw,mcu-ref = "{mcu["ref"]}";',
        f'    aifw,mcu-mpn = "{mcu["mpn"]}";',
        "",
    ]

    if idx["dbg_uart_bus"] is not None:
        lines.extend(
            [
                "    chosen {",
                '        stdout-path = "serial1:115200n8";',
                "    };",
                "",
            ]
        )

    alias_entries: list[str] = []
    if idx["dbg_uart_bus"] is not None:
        alias_entries.append("serial1 = &dbg_uart;")
    if idx["uart0_bus"] is not None:
        alias_entries.append("serial0 = &uart0;")
    if idx["i2c_bus"] is not None:
        alias_entries.append("i2c1 = &i2c1;")
    if idx["eth_bus"] is not None:
        alias_entries.append("ethernet0 = &eth0;")
    for i, hb in enumerate(idx["hdmi_buses"]):
        hlabel = _bus_dts_label("hdmi", hb["name"], i)
        alias_entries.append(f"{hlabel} = &{hlabel};")
    for i, db in enumerate(idx["dsi_buses"]):
        dlabel = _bus_dts_label("dsi", db["name"], i)
        alias_entries.append(f"{dlabel} = &{dlabel};")
    for i, cb in enumerate(idx["csi_buses"]):
        clabel = _bus_dts_label("csi", cb["name"], i)
        alias_entries.append(f"{clabel} = &{clabel};")

    if alias_entries:
        lines.append("    aliases {")
        for entry in alias_entries:
            lines.append(f"        {entry}")
        lines.extend(["    };", ""])

    # Clocks
    lines.append("    clocks {")
    for c in idx["clocks"]:
        cname = sanitize_c_ident(c["net"] or c["ref"]).lower()
        cnode = cname.replace("_", "-")
        hz = c["frequency_hz"] or 0
        lines.append(f"        {cname}: {cnode} {{")
        lines.append('            compatible = "fixed-clock";')
        lines.append("            #clock-cells = <0>;")
        lines.append(f"            clock-frequency = <{hz}>;")
        lines.append(f'            clock-output-names = "{c["net"]}";')
        lines.append(f'            aifw,part-ref = "{c["ref"]}";')
        lines.append(f'            aifw,part-mpn = "{c["mpn"]}";')
        if c["mcu_pins"]:
            lines.append(f"            aifw,mcu-pin = <{c['mcu_pins'][0]}>;")
        lines.append("        };")
    lines.append("    };")
    lines.append("")

    # Regulators
    lines.append("    regulators {")
    for r in contract.get("power_rails", []):
        if r["kind"] != "supply":
            continue
        rident = sanitize_c_ident(r["net"]).lower()
        rnode = f"regulator-{rident.replace('_', '-')}"
        uv = (r["nominal_mv"] or 0) * 1000
        lines.append(f"        reg_{rident}: {rnode} {{")
        lines.append('            compatible = "regulator-fixed";')
        lines.append(f'            regulator-name = "{r["net"]}";')
        lines.append(f"            regulator-min-microvolt = <{uv}>;")
        lines.append(f"            regulator-max-microvolt = <{uv}>;")
        if r["regulators"]:
            reg0 = r["regulators"][0]
            lines.append(f'            aifw,part-ref = "{reg0["ref"]}";')
            lines.append(f'            aifw,part-mpn = "{reg0["mpn"]}";')
            if reg0["input_rails"]:
                in_id = sanitize_c_ident(reg0["input_rails"][0]).lower()
                lines.append(f"            vin-supply = <&reg_{in_id}>;")
            if reg0["enable_mcu_pins"]:
                lines.append(f"            enable-gpios = <&gpio {reg0['enable_mcu_pins'][0]} 0>;")
            else:
                lines.append("            regulator-always-on;")
            if reg0["pgood_mcu_pins"]:
                lines.append(f"            aifw,pgood-pin = <{reg0['pgood_mcu_pins'][0]}>;")
        else:
            lines.append("            regulator-always-on;")
        lines.append("        };")
    lines.append("    };")
    lines.append("")

    pbn = idx["pins_by_net"]

    # GPIO LEDs
    if "LED_ACT_SIG" in pbn:
        led_pin = pbn["LED_ACT_SIG"]["pin"]
        lines.extend(
            [
                "    leds {",
                '        compatible = "gpio-leds";',
                "        led_act: led-act {",
                '            label = "ACT";',
                f"            gpios = <&gpio {led_pin} 0>;",
                '            linux,default-trigger = "heartbeat";',
                "        };",
                "    };",
                "",
            ]
        )

    # GPIO Power Button
    if "PWR_BTN_N" in pbn:
        btn_pin = pbn["PWR_BTN_N"]["pin"]
        lines.extend(
            [
                "    gpio-keys {",
                '        compatible = "gpio-keys";',
                "        pwr_btn: power-button {",
                '            label = "Power Button";',
                "            linux,code = <116>;",
                f"            gpios = <&gpio {btn_pin} 1>;",
                "            debounce-interval = <20>;",
                "        };",
                "    };",
                "",
            ]
        )

    # PWM Thermal Fan + Standard Linux thermal-zones
    if idx["fan_bus"] is not None:
        fs = idx["fan_bus"]["signals"]
        pwm_pin = fs["pwm"]["mcu_pin"]
        tach_pin = fs["tach"]["mcu_pin"]
        period_ns = int(1_000_000_000 // idx["fan_bus"]["nominal_pwm_hz"])
        ppr = idx["fan_bus"]["tach_pulses_per_rev"]
        tp = contract.get("thermal_profiles") or {}
        skus = tp.get("sku_cooling_profiles") or {}
        passive_cfg = skus.get("SKU_B_PASSIVE_CNC_ARMOR") or {}
        soft_mc = int(passive_cfg.get("dvfs_soft_throttle_c", 75)) * 1000
        crit_mc = int(passive_cfg.get("critical_throttle_c", 85)) * 1000
        lines.extend(
            [
                "    fan0: pwm-fan {",
                '        compatible = "pwm-fan";',
                f"        pwms = <&pwm_fan 0 {period_ns} 0>;",
                f"        aifw,pwm-pin = <{pwm_pin}>;",
                f"        aifw,tach-pin = <{tach_pin}>;",
                "        interrupt-parent = <&gpio>;",
                f"        interrupts = <{tach_pin} 1>;",
                f"        pulses-per-revolution = <{ppr}>;",
                "        cooling-levels = <0 76 140 204 255>;",
                "        #cooling-cells = <2>;",
                "    };",
                "",
                "    thermal-zones {",
                "        cpu_thermal: cpu-thermal {",
                "            polling-delay-passive = <500>;",
                "            polling-delay = <1000>;",
                "            thermal-sensors = <&soc_thermal 0>;",
                "            trips {",
                "                fan_active0: trip-active0 {",
                "                    temperature = <45000>;",
                "                    hysteresis = <3000>;",
                '                    type = "active";',
                "                };",
                "                fan_active1: trip-active1 {",
                "                    temperature = <55000>;",
                "                    hysteresis = <3000>;",
                '                    type = "active";',
                "                };",
                "                fan_active2: trip-active2 {",
                "                    temperature = <65000>;",
                "                    hysteresis = <3000>;",
                '                    type = "active";',
                "                };",
                "                passive_soft: trip-passive {",
                f"                    temperature = <{soft_mc}>;",
                "                    hysteresis = <2000>;",
                '                    type = "passive";',
                "                };",
                "                cpu_crit: trip-crit {",
                f"                    temperature = <{crit_mc}>;",
                "                    hysteresis = <0>;",
                '                    type = "critical";',
                "                };",
                "            };",
                "            cooling-maps {",
                "                map0 {",
                "                    trip = <&fan_active0>;",
                "                    cooling-device = <&fan0 1 1>;",
                "                };",
                "                map1 {",
                "                    trip = <&fan_active1>;",
                "                    cooling-device = <&fan0 2 2>;",
                "                };",
                "                map2 {",
                "                    trip = <&fan_active2>;",
                "                    cooling-device = <&fan0 3 3>;",
                "                };",
                "                map3 {",
                "                    trip = <&passive_soft>;",
                "                    cooling-device = <&fan0 4 4>;",
                "                };",
                "            };",
                "        };",
                "    };",
                "",
            ]
        )

    # SoC peripheral bus
    lines.extend(
        [
            "    soc {",
            '        compatible = "simple-bus";',
            "        #address-cells = <1>;",
            "        #size-cells = <1>;",
            "        ranges;",
            "",
            "        gpio: gpio@7d508500 {",
            f'            compatible = "{dt_compat}-gpio", "brcm,brcmstb-gpio";',
            "            reg = <0x7d508500 0x40>;",
            "            #address-cells = <0>;",
            "            gpio-controller;",
            "            #gpio-cells = <2>;",
            "            interrupt-controller;",
            "            #interrupt-cells = <2>;",
            f"            ngpios = <{mcu['total_pins']}>;",
            "        };",
            "",
        ]
    )

    if idx["fan_bus"] is not None:
        fs = idx["fan_bus"]["signals"]
        lines.extend(
            [
                "        soc_thermal: thermal@7d5d2200 {",
                f'            compatible = "{dt_compat}-thermal", "brcm,avs-tmon";',
                "            reg = <0x7d5d2200 0x20>;",
                "            #thermal-sensor-cells = <1>;",
                '            status = "okay";',
                "        };",
                "",
                "        pwm_fan: pwm@7d50c000 {",
                '            compatible = "aifw,pwm-controller";',
                "            reg = <0x7d50c000 0x20>;",
                "            #pwm-cells = <3>;",
                f"            aifw,pins = <{fs['pwm']['mcu_pin']}>;",
                '            status = "okay";',
                "        };",
                "",
            ]
        )

    # I2C1 + RTC
    i2c_label_by_name: dict[str, str] = {}
    if idx["i2c_bus"] is not None:
        ib = idx["i2c_bus"]
        i2c_label_by_name[ib["name"].upper()] = "i2c1"
        sda_pin = ib["signals"]["sda"]["mcu_pin"]
        scl_pin = ib["signals"]["scl"]["mcu_pin"]
        lines.extend(
            [
                "        i2c1: i2c@7d508200 {",
                '            compatible = "aifw,i2c-controller";',
                "            reg = <0x7d508200 0x20>;",
                "            #address-cells = <1>;",
                "            #size-cells = <0>;",
                "            clock-frequency = <400000>;",
                f"            sda-gpios = <&gpio {sda_pin} 6>;",
                f"            scl-gpios = <&gpio {scl_pin} 6>;",
                '            status = "okay";',
            ]
        )
        if idx["rtc_peer"] is not None:
            prof = idx["rtc_peer"]["profile"]
            addr = prof["i2c_addr_7bit"]
            lines.extend(
                [
                    "",
                    f"            rtc@{addr:02x} {{",
                    f'                compatible = "{prof["compatible"][0]}";',
                    f"                reg = <0x{addr:02x}>;",
                    f'                aifw,part-ref = "{idx["rtc_peer"]["ref"]}";',
                ]
            )
            if "irq" in ib["signals"]:
                irq_pin = ib["signals"]["irq"]["mcu_pin"]
                lines.append("                interrupt-parent = <&gpio>;")
                lines.append(f"                interrupts = <{irq_pin} 2>;")
            lines.append("            };")
        lines.extend(["        };", ""])

    # EEPROM SPI + W25Q128
    if idx["eeprom_bus"] is not None:
        eb = idx["eeprom_bus"]
        cs_pin = eb["signals"]["cs"]["mcu_pin"]
        sck_pin = eb["signals"]["sclk"]["mcu_pin"]
        mosi_pin = eb["signals"]["mosi"]["mcu_pin"]
        miso_pin = eb["signals"]["miso"]["mcu_pin"]
        prof = idx["eeprom_peer"]["profile"]
        lines.extend(
            [
                "        spi_eeprom: spi@7d504000 {",
                '            compatible = "aifw,spi-controller";',
                "            reg = <0x7d504000 0x40>;",
                "            #address-cells = <1>;",
                "            #size-cells = <0>;",
                f"            cs-gpios = <&gpio {cs_pin} 1>;",
                f"            aifw,pins = <{sck_pin} {mosi_pin} {miso_pin} {cs_pin}>;",
                '            status = "okay";',
                "",
                "            flash@0 {",
                f'                compatible = "{prof["compatible"][0]}", "{prof["compatible"][1]}";',
                "                reg = <0>;",
                f"                spi-max-frequency = <{prof['max_freq_hz']}>;",
                f'                aifw,part-ref = "{idx["eeprom_peer"]["ref"]}";',
                "            };",
                "        };",
                "",
            ]
        )

    # Additional SPI buses (e.g. SPI0 on GPIO40)
    for sb in contract.get("buses", {}).get("spi", []):
        if idx["eeprom_bus"] is not None and sb["name"] == idx["eeprom_bus"]["name"]:
            continue
        sigs = sb["signals"]
        if all(k in sigs for k in ("sclk", "mosi", "miso", "cs")):
            lname = sanitize_c_ident(sb["name"]).lower()
            lines.extend(
                [
                    f"        {lname}: spi@7d504100 {{",
                    '            compatible = "aifw,spi-controller";',
                    "            reg = <0x7d504100 0x40>;",
                    f"            cs-gpios = <&gpio {sigs['cs']['mcu_pin']} 1>;",
                    f"            aifw,pins = <{sigs['sclk']['mcu_pin']} {sigs['mosi']['mcu_pin']} {sigs['miso']['mcu_pin']} {sigs['cs']['mcu_pin']}>;",
                    '            status = "okay";',
                    "        };",
                    "",
                ]
            )

    # Ethernet RMII + DP83848IVV
    if idx["eth_bus"] is not None:
        es = idx["eth_bus"]["signals"]
        epins = " ".join(str(es[k]["mcu_pin"]) for k in sorted(es))
        lines.extend(
            [
                "        eth0: ethernet@7d580000 {",
                '            compatible = "aifw,rmii-mac";',
                "            reg = <0x7d580000 0x1000>;",
                '            phy-mode = "rmii";',
                f"            aifw,pins = <{epins}>;",
            ]
        )
        if idx["eth_clk"] is not None:
            ecname = sanitize_c_ident(idx["eth_clk"]["net"]).lower()
            lines.append(f"            clocks = <&{ecname}>;")
            lines.append('            clock-names = "rmii_ref";')
        lines.append('            status = "okay";')
        if idx["eth_peer"] is not None:
            prof = idx["eth_peer"]["profile"]
            addr = prof["mdio_addr"]
            lines.extend(
                [
                    "",
                    "            mdio {",
                    "                #address-cells = <1>;",
                    "                #size-cells = <0>;",
                    f"                eth_phy: ethernet-phy@{addr} {{",
                    f'                    compatible = "{prof["compatible"][0]}", "ethernet-phy-ieee802.3-c22";',
                    f"                    reg = <{addr}>;",
                    f'                    aifw,part-ref = "{idx["eth_peer"]["ref"]}";',
                    "                };",
                    "            };",
                ]
            )
        lines.extend(["        };", ""])

    # Wi-Fi SDIO
    if idx["wifi_bus"] is not None:
        ws = idx["wifi_bus"]["signals"]
        wpins = " ".join(str(ws[k]["mcu_pin"]) for k in ("clk", "cmd", "d0", "d1") if k in ws)
        lines.extend(
            [
                "        mmc_wifi: mmc@7d506000 {",
                '            compatible = "aifw,sdio-host";',
                "            reg = <0x7d506000 0x100>;",
                "            bus-width = <2>;",
                "            non-removable;",
                f"            aifw,pins = <{wpins}>;",
            ]
        )
        if "rst_n" in ws:
            lines.append(f"            reset-gpios = <&gpio {ws['rst_n']['mcu_pin']} 1>;")
        lines.extend(['            status = "okay";', "        };", ""])

    # SD Card
    if idx["sd_bus"] is not None:
        ss = idx["sd_bus"]["signals"]
        spins = " ".join(str(ss[k]["mcu_pin"]) for k in sorted(ss))
        lines.extend(
            [
                "        mmc_sd: mmc@7d507000 {",
                '            compatible = "aifw,sdhci";',
                "            reg = <0x7d507000 0x100>;",
                f"            aifw,pins = <{spins}>;",
                '            status = "okay";',
                "        };",
                "",
            ]
        )

    # PCIe
    if idx["pcie_bus"] is not None:
        ps = idx["pcie_bus"]["signals"]
        ppins = " ".join(str(ps[k]["mcu_pin"]) for k in sorted(ps))
        lines.extend(
            [
                "        pcie0: pcie@7d510000 {",
                '            compatible = "aifw,pcie-rc";',
                "            reg = <0x7d510000 0x1000>;",
                f"            aifw,pins = <{ppins}>;",
            ]
        )
        if "perst_n" in ps:
            lines.append(f"            reset-gpios = <&gpio {ps['perst_n']['mcu_pin']} 1>;")
        lines.extend(['            status = "okay";', "        };", ""])

    # UARTs
    primary_clk_label = (
        sanitize_c_ident(idx["primary_clk"]["net"] or idx["primary_clk"]["ref"]).lower()
        if idx["primary_clk"]
        else None
    )
    if idx["uart0_bus"] is not None:
        us = idx["uart0_bus"]["signals"]
        lines.extend(
            [
                "        uart0: serial@7d001000 {",
                '            compatible = "arm,pl011", "arm,primecell";',
                "            reg = <0x7d001000 0x200>;",
                f"            aifw,pins = <{us['tx']['mcu_pin']} {us['rx']['mcu_pin']}>;",
            ]
        )
        if primary_clk_label:
            lines.append(f"            clocks = <&{primary_clk_label}>;")
        lines.extend(['            status = "okay";', "        };", ""])

    if idx["dbg_uart_bus"] is not None:
        ds = idx["dbg_uart_bus"]["signals"]
        lines.extend(
            [
                "        dbg_uart: serial@7d001200 {",
                '            compatible = "arm,pl011", "arm,primecell";',
                "            reg = <0x7d001200 0x200>;",
                f"            aifw,pins = <{ds['tx']['mcu_pin']} {ds['rx']['mcu_pin']}>;",
            ]
        )
        if primary_clk_label:
            lines.append(f"            clocks = <&{primary_clk_label}>;")
        lines.extend(['            status = "okay";', "        };", ""])

    # HDMI Display Outputs
    for i, hb in enumerate(idx["hdmi_buses"]):
        hlabel = _bus_dts_label("hdmi", hb["name"], i)
        base_addr = 0x7EF00700 + i * 0x5000
        hpins = _ordered_bus_pins(
            hb["signals"],
            (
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
                "cec",
            ),
        )
        lines.extend(
            [
                f"        {hlabel}: hdmi@{base_addr:x} {{",
                '            compatible = "aifw,hdmi-tx";',
                f"            reg = <0x{base_addr:x} 0x1000>;",
            ]
        )
        if hb.get("peers"):
            peer0 = hb["peers"][0]
            lines.append(f'            aifw,part-ref = "{peer0["ref"]}";')
            lines.append(f'            aifw,part-mpn = "{peer0["mpn"]}";')
        if hpins:
            lines.append(f"            aifw,pins = <{' '.join(hpins)}>;")
        if hb.get("signal_coverage"):
            lines.append(f'            aifw,signal-coverage = "{hb["signal_coverage"]}";')
        lines.extend(['            status = "okay";', "        };", ""])

    # MIPI-DSI Display Interfaces
    for i, db in enumerate(idx["dsi_buses"]):
        dlabel = _bus_dts_label("dsi", db["name"], i)
        base_addr = 0x7D518000 + i * 0x1000
        dpins = _ordered_bus_pins(
            db["signals"],
            (
                "clk",
                "clk_p",
                "clk_n",
                "d0",
                "d0_p",
                "d0_n",
                "d1",
                "d1_p",
                "d1_n",
                "d2",
                "d2_p",
                "d2_n",
                "d3",
                "d3_p",
                "d3_n",
                "te",
                "rst_n",
            ),
        )
        lines.extend(
            [
                f"        {dlabel}: dsi@{base_addr:x} {{",
                '            compatible = "aifw,mipi-dsi";',
                f"            reg = <0x{base_addr:x} 0x1000>;",
            ]
        )
        if db.get("peers"):
            peer0 = db["peers"][0]
            lines.append(f'            aifw,part-ref = "{peer0["ref"]}";')
            lines.append(f'            aifw,part-mpn = "{peer0["mpn"]}";')
        if dpins:
            lines.append(f"            aifw,pins = <{' '.join(dpins)}>;")
        ctrl_i2c = db.get("control_i2c")
        if ctrl_i2c and ctrl_i2c.upper() in i2c_label_by_name:
            lines.append(f"            aifw,i2c-ctrl = <&{i2c_label_by_name[ctrl_i2c.upper()]}>;")
        lines.extend(['            status = "okay";', "        };", ""])

    # MIPI-CSI Camera Interfaces
    for i, cb in enumerate(idx["csi_buses"]):
        clabel = _bus_dts_label("csi", cb["name"], i)
        base_addr = 0x7D51A000 + i * 0x1000
        cpins = _ordered_bus_pins(
            cb["signals"],
            (
                "clk",
                "clk_p",
                "clk_n",
                "d0",
                "d0_p",
                "d0_n",
                "d1",
                "d1_p",
                "d1_n",
                "d2",
                "d2_p",
                "d2_n",
                "d3",
                "d3_p",
                "d3_n",
                "rst_n",
                "pwdn",
            ),
        )
        lines.extend(
            [
                f"        {clabel}: csi@{base_addr:x} {{",
                '            compatible = "aifw,mipi-csi";',
                f"            reg = <0x{base_addr:x} 0x1000>;",
            ]
        )
        if cb.get("peers"):
            peer0 = cb["peers"][0]
            lines.append(f'            aifw,part-ref = "{peer0["ref"]}";')
            lines.append(f'            aifw,part-mpn = "{peer0["mpn"]}";')
        if cpins:
            lines.append(f"            aifw,pins = <{' '.join(cpins)}>;")
        ctrl_i2c = cb.get("control_i2c")
        if ctrl_i2c and ctrl_i2c.upper() in i2c_label_by_name:
            lines.append(f"            aifw,i2c-ctrl = <&{i2c_label_by_name[ctrl_i2c.upper()]}>;")
        lines.extend(['            status = "okay";', "        };", ""])

    lines.extend(["    };", "};", ""])
    return "\n".join(lines)


BOARD_HAL_H = """/*
 * AI-FW Contract-Enforced Hardware Abstraction Layer (Freestanding C11).
 * All GPIO/PWM/TACH/SPI-CS APIs require `board_pin_t` from board_contract.h.
 */

#ifndef AIFW_BOARD_HAL_H
#define AIFW_BOARD_HAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "board_contract.h"

typedef enum {
    HAL_OK = 0,
    HAL_ERR_IO = -1,
    HAL_ERR_TIMEOUT = -2,
    HAL_ERR_INVALID = -3,
    HAL_ERR_NACK = -4,
    HAL_ERR_UNSUPPORTED = -5
} hal_status_t;

/* GPIO */
void hal_gpio_config_input(board_pin_t pin, bool pull_up);
void hal_gpio_config_output(board_pin_t pin, bool init_high);
bool hal_gpio_read(board_pin_t pin);
void hal_gpio_write(board_pin_t pin, bool high);

/* PWM & Tachometer */
hal_status_t hal_pwm_init(board_pin_t pin, uint32_t freq_hz);
hal_status_t hal_pwm_set_duty_permille(board_pin_t pin, uint16_t permille);
hal_status_t hal_tach_read_pulses(board_pin_t pin, uint32_t *out_pulses, uint32_t *out_window_ms);

/* On-die thermal sensor (millicelsius, e.g., 55000 == 55.0 C) */
hal_status_t hal_thermal_read_millicelsius(int32_t *out_mc);

/* Bus interfaces */
hal_status_t hal_i2c_transfer(
    uint8_t bus_id,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    uint8_t *rx,
    size_t rx_len
);

hal_status_t hal_spi_transfer(
    uint8_t bus_id,
    board_pin_t cs_pin,
    const uint8_t *tx,
    uint8_t *rx,
    size_t len
);

hal_status_t hal_mdio_read(uint8_t phy_addr, uint8_t reg_addr, uint16_t *out_val);
hal_status_t hal_mdio_write(uint8_t phy_addr, uint8_t reg_addr, uint16_t val);

hal_status_t hal_uart_init(uint8_t uart_id, uint32_t baud_hz, uint32_t refclk_hz);
hal_status_t hal_uart_write(uint8_t uart_id, const uint8_t *buf, size_t len);

/* Monotonic time & runtime contract identity */
uint32_t hal_millis(void);
const char *hal_board_contract_sha256(void);

#endif /* AIFW_BOARD_HAL_H */
"""

POWER_SEQ_H = """/*
 * Power Sequencing, Brownout Protection & Long-Press Shutdown State Machine.
 * All pin references come exclusively from board_contract.h.
 */

#ifndef AIFW_POWER_SEQ_H
#define AIFW_POWER_SEQ_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    PWR_STATE_OFF = 0,
    PWR_STATE_WAIT_3V3_PG,
    PWR_STATE_ENABLE_1V8,
    PWR_STATE_WAIT_1V1_PG,
    PWR_STATE_RELEASE_RESETS,
    PWR_STATE_RUNNING,
    PWR_STATE_SHUTDOWN_SEQ,
    PWR_STATE_SHUTDOWN_DONE,
    PWR_STATE_FAULT_TIMEOUT,
    PWR_STATE_FAULT_BROWNOUT
} pwr_state_t;

typedef enum {
    PWR_FAULT_NONE = 0,
    PWR_FAULT_3V3_TIMEOUT,
    PWR_FAULT_1V1_TIMEOUT,
    PWR_FAULT_3V3_BROWNOUT,
    PWR_FAULT_1V1_BROWNOUT,
    PWR_FAULT_CONTRACT_MISMATCH
} pwr_fault_t;

typedef struct {
    pwr_state_t state;
    pwr_fault_t fault;
    uint32_t state_enter_ms;
    uint32_t t_3v3_ok_ms;
    uint32_t t_1v8_en_ms;
    uint32_t t_1v1_ok_ms;
    uint32_t t_running_ms;
    uint32_t t_shutdown_ms;
    uint32_t btn_press_start_ms;
    uint32_t btn_last_hold_ms;
    uint32_t short_press_count;
    uint8_t pg_debounce_cnt;
    bool btn_pressed;
    bool en_1v8_asserted;
    bool resets_released;
    bool led_act_on;
} pwr_seq_ctx_t;

#define PWR_PG_TIMEOUT_MS         50U
#define PWR_RESET_SETTLE_MS       20U
#define PWR_PG_DEBOUNCE_TICKS     2U
#define PWR_BTN_LONG_PRESS_MS     3000U
#define PWR_BTN_SHORT_MIN_MS      50U

void power_seq_init(pwr_seq_ctx_t *ctx, uint32_t now_ms);
void power_seq_start(pwr_seq_ctx_t *ctx, uint32_t now_ms);
void power_seq_step(pwr_seq_ctx_t *ctx, uint32_t now_ms);
void power_seq_force_fault(pwr_seq_ctx_t *ctx, pwr_fault_t fault, uint32_t now_ms);
const char *power_seq_state_name(pwr_state_t state);
const char *power_seq_fault_name(pwr_fault_t fault);

#endif /* AIFW_POWER_SEQ_H */
"""

POWER_SEQ_C = """/*
 * Power Sequencing, Brownout Protection & Long-Press Shutdown State Machine.
 * Freestanding C11 — zero libc dependencies, zero hardcoded pin numbers.
 */

#include "power_seq.h"
#include "board_contract.h"
#include "board_hal.h"

static void power_seq_safe_teardown(pwr_seq_ctx_t *ctx) {
#if BOARD_HAS_PCIE_PERST
    hal_gpio_write(BOARD_SIG_PCIE_PERST_N, false);
#endif
#if BOARD_HAS_WIFI_RST
    hal_gpio_write(BOARD_SIG_WIFI_RST_N, false);
#endif
    ctx->resets_released = false;

#if BOARD_HAS_EN_1V8
    hal_gpio_write(BOARD_SIG_EN_1V8, false);
#endif
    ctx->en_1v8_asserted = false;

#if BOARD_HAS_LED_ACT
    hal_gpio_write(BOARD_SIG_LED_ACT_SIG, false);
#endif
    ctx->led_act_on = false;
}

void power_seq_init(pwr_seq_ctx_t *ctx, uint32_t now_ms) {
    ctx->state = PWR_STATE_OFF;
    ctx->fault = PWR_FAULT_NONE;
    ctx->state_enter_ms = now_ms;
    ctx->t_3v3_ok_ms = 0U;
    ctx->t_1v8_en_ms = 0U;
    ctx->t_1v1_ok_ms = 0U;
    ctx->t_running_ms = 0U;
    ctx->t_shutdown_ms = 0U;
    ctx->btn_press_start_ms = 0U;
    ctx->btn_last_hold_ms = 0U;
    ctx->short_press_count = 0U;
    ctx->pg_debounce_cnt = 0U;
    ctx->btn_pressed = false;
    ctx->en_1v8_asserted = false;
    ctx->resets_released = false;
    ctx->led_act_on = false;

#if BOARD_HAS_PG_3V3
    hal_gpio_config_input(BOARD_SIG_PG_3V3, false);
#endif
#if BOARD_HAS_PG_1V1
    hal_gpio_config_input(BOARD_SIG_PG_1V1, false);
#endif
#if BOARD_HAS_PWR_BTN
    hal_gpio_config_input(BOARD_SIG_PWR_BTN_N, true);
#endif
#if BOARD_HAS_EN_1V8
    hal_gpio_config_output(BOARD_SIG_EN_1V8, false);
#endif
#if BOARD_HAS_PCIE_PERST
    hal_gpio_config_output(BOARD_SIG_PCIE_PERST_N, false);
#endif
#if BOARD_HAS_WIFI_RST
    hal_gpio_config_output(BOARD_SIG_WIFI_RST_N, false);
#endif
#if BOARD_HAS_LED_ACT
    hal_gpio_config_output(BOARD_SIG_LED_ACT_SIG, false);
#endif
}

void power_seq_start(pwr_seq_ctx_t *ctx, uint32_t now_ms) {
    ctx->fault = PWR_FAULT_NONE;
    ctx->pg_debounce_cnt = 0U;
    ctx->state_enter_ms = now_ms;
#if BOARD_HAS_POWER_SEQ
    ctx->state = PWR_STATE_WAIT_3V3_PG;
#else
    ctx->t_running_ms = now_ms;
    ctx->state = PWR_STATE_RUNNING;
#endif
}

void power_seq_force_fault(pwr_seq_ctx_t *ctx, pwr_fault_t fault, uint32_t now_ms) {
    power_seq_safe_teardown(ctx);
    ctx->fault = fault;
    ctx->state = PWR_STATE_FAULT_BROWNOUT;
    ctx->state_enter_ms = now_ms;
    ctx->t_shutdown_ms = now_ms;
}

void power_seq_step(pwr_seq_ctx_t *ctx, uint32_t now_ms) {
    uint32_t elapsed = now_ms - ctx->state_enter_ms;

    switch (ctx->state) {
        case PWR_STATE_OFF:
        case PWR_STATE_SHUTDOWN_DONE:
        case PWR_STATE_FAULT_TIMEOUT:
        case PWR_STATE_FAULT_BROWNOUT:
            break;

        case PWR_STATE_WAIT_3V3_PG: {
#if BOARD_HAS_PG_3V3
            bool pg3v3 = hal_gpio_read(BOARD_SIG_PG_3V3);
#else
            bool pg3v3 = true;
#endif
            if (pg3v3) {
                ctx->pg_debounce_cnt++;
                if (ctx->pg_debounce_cnt >= PWR_PG_DEBOUNCE_TICKS) {
                    ctx->t_3v3_ok_ms = now_ms;
                    ctx->pg_debounce_cnt = 0U;
                    ctx->state = PWR_STATE_ENABLE_1V8;
                    ctx->state_enter_ms = now_ms;
                }
            } else {
                ctx->pg_debounce_cnt = 0U;
                if (elapsed >= PWR_PG_TIMEOUT_MS) {
                    power_seq_safe_teardown(ctx);
                    ctx->fault = PWR_FAULT_3V3_TIMEOUT;
                    ctx->state = PWR_STATE_FAULT_TIMEOUT;
                    ctx->state_enter_ms = now_ms;
                }
            }
            break;
        }

        case PWR_STATE_ENABLE_1V8: {
#if BOARD_HAS_EN_1V8
            hal_gpio_write(BOARD_SIG_EN_1V8, true);
#endif
            ctx->en_1v8_asserted = true;
            ctx->t_1v8_en_ms = now_ms;
            ctx->pg_debounce_cnt = 0U;
            ctx->state = PWR_STATE_WAIT_1V1_PG;
            ctx->state_enter_ms = now_ms;
            break;
        }

        case PWR_STATE_WAIT_1V1_PG: {
#if BOARD_HAS_PG_3V3
            if (!hal_gpio_read(BOARD_SIG_PG_3V3)) {
                power_seq_force_fault(ctx, PWR_FAULT_3V3_BROWNOUT, now_ms);
                break;
            }
#endif
#if BOARD_HAS_PG_1V1
            bool pg1v1 = hal_gpio_read(BOARD_SIG_PG_1V1);
#else
            bool pg1v1 = true;
#endif
            if (pg1v1) {
                ctx->pg_debounce_cnt++;
                if (ctx->pg_debounce_cnt >= PWR_PG_DEBOUNCE_TICKS) {
                    ctx->t_1v1_ok_ms = now_ms;
                    ctx->pg_debounce_cnt = 0U;
                    ctx->state = PWR_STATE_RELEASE_RESETS;
                    ctx->state_enter_ms = now_ms;
                }
            } else {
                ctx->pg_debounce_cnt = 0U;
                if (elapsed >= PWR_PG_TIMEOUT_MS) {
                    power_seq_safe_teardown(ctx);
                    ctx->fault = PWR_FAULT_1V1_TIMEOUT;
                    ctx->state = PWR_STATE_FAULT_TIMEOUT;
                    ctx->state_enter_ms = now_ms;
                }
            }
            break;
        }

        case PWR_STATE_RELEASE_RESETS: {
#if BOARD_HAS_PG_3V3
            if (!hal_gpio_read(BOARD_SIG_PG_3V3)) {
                power_seq_force_fault(ctx, PWR_FAULT_3V3_BROWNOUT, now_ms);
                break;
            }
#endif
#if BOARD_HAS_PG_1V1
            if (!hal_gpio_read(BOARD_SIG_PG_1V1)) {
                power_seq_force_fault(ctx, PWR_FAULT_1V1_BROWNOUT, now_ms);
                break;
            }
#endif
            if (elapsed >= PWR_RESET_SETTLE_MS) {
#if BOARD_HAS_PCIE_PERST
                hal_gpio_write(BOARD_SIG_PCIE_PERST_N, true);
#endif
#if BOARD_HAS_WIFI_RST
                hal_gpio_write(BOARD_SIG_WIFI_RST_N, true);
#endif
                ctx->resets_released = true;
#if BOARD_HAS_LED_ACT
                hal_gpio_write(BOARD_SIG_LED_ACT_SIG, true);
#endif
                ctx->led_act_on = true;
                ctx->t_running_ms = now_ms;
                ctx->state = PWR_STATE_RUNNING;
                ctx->state_enter_ms = now_ms;
            }
            break;
        }

        case PWR_STATE_RUNNING: {
#if BOARD_HAS_PG_3V3
            if (!hal_gpio_read(BOARD_SIG_PG_3V3)) {
                power_seq_force_fault(ctx, PWR_FAULT_3V3_BROWNOUT, now_ms);
                break;
            }
#endif
#if BOARD_HAS_PG_1V1
            if (!hal_gpio_read(BOARD_SIG_PG_1V1)) {
                power_seq_force_fault(ctx, PWR_FAULT_1V1_BROWNOUT, now_ms);
                break;
            }
#endif
#if BOARD_HAS_PWR_BTN
            /* Active-low tactile switch with pull-up resistor R_PWR_PU */
            bool btn_down = !hal_gpio_read(BOARD_SIG_PWR_BTN_N);
            if (btn_down) {
                if (!ctx->btn_pressed) {
                    ctx->btn_pressed = true;
                    ctx->btn_press_start_ms = now_ms;
                } else {
                    uint32_t hold_ms = now_ms - ctx->btn_press_start_ms;
                    ctx->btn_last_hold_ms = hold_ms;
                    if (hold_ms >= PWR_BTN_LONG_PRESS_MS) {
                        ctx->state = PWR_STATE_SHUTDOWN_SEQ;
                        ctx->state_enter_ms = now_ms;
                    }
                }
            } else if (ctx->btn_pressed) {
                uint32_t hold_ms = now_ms - ctx->btn_press_start_ms;
                ctx->btn_last_hold_ms = hold_ms;
                ctx->btn_pressed = false;
                if (hold_ms >= PWR_BTN_SHORT_MIN_MS && hold_ms < PWR_BTN_LONG_PRESS_MS) {
                    ctx->short_press_count++;
                }
            }
#endif
            break;
        }

        case PWR_STATE_SHUTDOWN_SEQ: {
            power_seq_safe_teardown(ctx);
            ctx->t_shutdown_ms = now_ms;
            ctx->state = PWR_STATE_SHUTDOWN_DONE;
            ctx->state_enter_ms = now_ms;
            break;
        }
    }
}

const char *power_seq_state_name(pwr_state_t state) {
    switch (state) {
        case PWR_STATE_OFF: return "OFF";
        case PWR_STATE_WAIT_3V3_PG: return "WAIT_3V3_PG";
        case PWR_STATE_ENABLE_1V8: return "ENABLE_1V8";
        case PWR_STATE_WAIT_1V1_PG: return "WAIT_1V1_PG";
        case PWR_STATE_RELEASE_RESETS: return "RELEASE_RESETS";
        case PWR_STATE_RUNNING: return "RUNNING";
        case PWR_STATE_SHUTDOWN_SEQ: return "SHUTDOWN_SEQ";
        case PWR_STATE_SHUTDOWN_DONE: return "SHUTDOWN_DONE";
        case PWR_STATE_FAULT_TIMEOUT: return "FAULT_TIMEOUT";
        case PWR_STATE_FAULT_BROWNOUT: return "FAULT_BROWNOUT";
    }
    return "UNKNOWN";
}

const char *power_seq_fault_name(pwr_fault_t fault) {
    switch (fault) {
        case PWR_FAULT_NONE: return "NONE";
        case PWR_FAULT_3V3_TIMEOUT: return "3V3_TIMEOUT";
        case PWR_FAULT_1V1_TIMEOUT: return "1V1_TIMEOUT";
        case PWR_FAULT_3V3_BROWNOUT: return "3V3_BROWNOUT";
        case PWR_FAULT_1V1_BROWNOUT: return "1V1_BROWNOUT";
        case PWR_FAULT_CONTRACT_MISMATCH: return "CONTRACT_MISMATCH";
    }
    return "UNKNOWN";
}
"""

THERMAL_FAN_H = """/*
 * 25 kHz PWM + TACH Closed-Loop Thermal Fan Controller & Stall Detector.
 * Freestanding C11 — all pin & frequency constants locked to board_contract.h.
 */

#ifndef AIFW_THERMAL_FAN_H
#define AIFW_THERMAL_FAN_H

#include <stdbool.h>
#include <stdint.h>

typedef enum {
    FAN_STATE_OFF = 0,
    FAN_STATE_SPINUP,
    FAN_STATE_RUNNING,
    FAN_STATE_KICK_RETRY,
    FAN_STATE_FAULT_STALL
} fan_state_t;

typedef enum {
    FAN_FAULT_NONE = 0,
    FAN_FAULT_STALL_DETECTED,
    FAN_FAULT_STALL_LATCHED,
    FAN_FAULT_TACH_OVERSPEED,
    FAN_FAULT_SENSOR_IO
} fan_fault_t;

typedef enum {
    THERMAL_PROFILE_ACTIVE_PWM = 0,
    THERMAL_PROFILE_PASSIVE_ARMOR = 1
} thermal_profile_t;

typedef struct {
    fan_state_t state;
    fan_fault_t fault;
    thermal_profile_t profile;
    int32_t last_temp_mc;
    uint16_t duty_permille;
    uint32_t measured_rpm;
    uint32_t pwm_freq_hz;
    uint32_t state_enter_ms;
    uint8_t stall_consecutive;
    uint8_t kick_retries;
    bool soft_throttle;
    bool thermal_throttle;
    bool overtemp_critical;
    bool initialized;
} thermal_fan_ctx_t;

#define FAN_TEMP_OFF_HYST_MC      42000
#define FAN_TEMP_ZONE1_MC         45000
#define FAN_TEMP_ZONE2_MC         55000
#define FAN_TEMP_ZONE3_MC         65000
#define FAN_TEMP_ZONE4_MC         75000
#define FAN_TEMP_CRITICAL_MC      85000

#define FAN_DUTY_OFF              0U
#define FAN_DUTY_ZONE1            300U
#define FAN_DUTY_ZONE2            550U
#define FAN_DUTY_ZONE3            800U
#define FAN_DUTY_FULL             1000U

#define FAN_SPINUP_GRACE_MS       1500U
#define FAN_KICK_DURATION_MS      1000U
#define FAN_STALL_RPM_MIN         300U
#define FAN_RECOVER_RPM_MIN       500U
#define FAN_OVERSPEED_RPM_MAX     20000U
#define FAN_STALL_SAMPLES_TRIP    3U
#define FAN_MAX_KICK_RETRIES      1U

bool thermal_fan_init(thermal_fan_ctx_t *ctx, uint32_t now_ms);
void thermal_fan_set_profile(thermal_fan_ctx_t *ctx, thermal_profile_t profile, uint32_t now_ms);
void thermal_fan_step(thermal_fan_ctx_t *ctx, uint32_t now_ms);
uint16_t thermal_fan_compute_duty(int32_t temp_mc, uint16_t prev_duty);
const char *thermal_fan_state_name(fan_state_t state);
const char *thermal_fan_fault_name(fan_fault_t fault);
const char *thermal_fan_profile_name(thermal_profile_t profile);

#endif /* AIFW_THERMAL_FAN_H */
"""

THERMAL_FAN_C = """/*
 * 25 kHz PWM + TACH Closed-Loop Thermal Fan Controller & Stall Detector.
 * Freestanding C11 — zero floating point, zero libc, zero hardcoded pins.
 */

#include "thermal_fan.h"
#include "board_contract.h"
#include "board_hal.h"

uint16_t thermal_fan_compute_duty(int32_t temp_mc, uint16_t prev_duty) {
    if (temp_mc >= FAN_TEMP_ZONE4_MC) {
        return FAN_DUTY_FULL;
    }
    if (temp_mc >= FAN_TEMP_ZONE3_MC) {
        return FAN_DUTY_ZONE3;
    }
    if (temp_mc >= FAN_TEMP_ZONE2_MC) {
        return FAN_DUTY_ZONE2;
    }
    if (temp_mc >= FAN_TEMP_ZONE1_MC) {
        return FAN_DUTY_ZONE1;
    }
    /* Hysteresis band between 42 C and 45 C to avoid hunting */
    if (prev_duty > FAN_DUTY_OFF && temp_mc >= FAN_TEMP_OFF_HYST_MC) {
        return FAN_DUTY_ZONE1;
    }
    return FAN_DUTY_OFF;
}

bool thermal_fan_init(thermal_fan_ctx_t *ctx, uint32_t now_ms) {
    ctx->state = FAN_STATE_OFF;
    ctx->fault = FAN_FAULT_NONE;
#if BOARD_HAS_FAN && (BOARD_THERMAL_PROFILE_DEFAULT == BOARD_THERMAL_PROFILE_PASSIVE_ARMOR)
    ctx->profile = THERMAL_PROFILE_PASSIVE_ARMOR;
#else
    ctx->profile = THERMAL_PROFILE_ACTIVE_PWM;
#endif
    ctx->last_temp_mc = 0;
    ctx->duty_permille = 0U;
    ctx->measured_rpm = 0U;
    ctx->state_enter_ms = now_ms;
    ctx->stall_consecutive = 0U;
    ctx->kick_retries = 0U;
    ctx->soft_throttle = false;
    ctx->thermal_throttle = false;
    ctx->overtemp_critical = false;
    ctx->initialized = false;

#if BOARD_HAS_FAN
    ctx->pwm_freq_hz = BOARD_FAN_PWM_FREQ_HZ;
    hal_gpio_config_input(BOARD_ROLE_FAN_TACH, true);
    if (hal_pwm_init(BOARD_ROLE_FAN_PWM, BOARD_FAN_PWM_FREQ_HZ) != HAL_OK) {
        return false;
    }
    if (hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, FAN_DUTY_OFF) != HAL_OK) {
        return false;
    }
    ctx->initialized = true;
    return true;
#else
    ctx->pwm_freq_hz = 0U;
    return true;
#endif
}

void thermal_fan_set_profile(thermal_fan_ctx_t *ctx, thermal_profile_t profile, uint32_t now_ms) {
    ctx->profile = profile;
    ctx->state = FAN_STATE_OFF;
    ctx->fault = FAN_FAULT_NONE;
    ctx->stall_consecutive = 0U;
    ctx->kick_retries = 0U;
    ctx->duty_permille = FAN_DUTY_OFF;
    ctx->state_enter_ms = now_ms;
#if BOARD_HAS_FAN
    if (ctx->initialized) {
        (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, FAN_DUTY_OFF);
    }
#endif
}

void thermal_fan_step(thermal_fan_ctx_t *ctx, uint32_t now_ms) {
#if !BOARD_HAS_FAN
    (void)ctx;
    (void)now_ms;
    return;
#else
    if (!ctx->initialized) {
        return;
    }

    int32_t temp_mc = 0;
    if (hal_thermal_read_millicelsius(&temp_mc) != HAL_OK) {
        ctx->fault = FAN_FAULT_SENSOR_IO;
        if (ctx->profile == THERMAL_PROFILE_ACTIVE_PWM) {
            /* Fail-safe: drive fan at 100% on thermal sensor failure */
            ctx->duty_permille = FAN_DUTY_FULL;
            (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, ctx->duty_permille);
        } else {
            ctx->soft_throttle = true;
            ctx->thermal_throttle = true;
        }
        return;
    }

    ctx->last_temp_mc = temp_mc;

    /* SKU B: Passive CNC aluminum thermal armor (no fan populated -> never latch stall) */
    if (ctx->profile == THERMAL_PROFILE_PASSIVE_ARMOR) {
        ctx->state = FAN_STATE_OFF;
        ctx->fault = FAN_FAULT_NONE;
        ctx->duty_permille = FAN_DUTY_OFF;
        ctx->measured_rpm = 0U;
        ctx->stall_consecutive = 0U;
        ctx->kick_retries = 0U;
        (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, FAN_DUTY_OFF);
        ctx->soft_throttle = (temp_mc >= BOARD_THERMAL_PASSIVE_SOFT_MC);
        ctx->thermal_throttle = ctx->soft_throttle;
        ctx->overtemp_critical = (temp_mc >= BOARD_THERMAL_CRITICAL_MC);
        return;
    }

    ctx->soft_throttle = (temp_mc >= FAN_TEMP_ZONE4_MC);
    ctx->thermal_throttle = ctx->soft_throttle;
    ctx->overtemp_critical = (temp_mc >= BOARD_THERMAL_CRITICAL_MC);

    /* Sample TACH RPM */
    uint32_t pulses = 0U;
    uint32_t window_ms = 0U;
    if (hal_tach_read_pulses(BOARD_ROLE_FAN_TACH, &pulses, &window_ms) == HAL_OK && window_ms > 0U) {
        uint64_t num = (uint64_t)pulses * 60000ULL;
        uint64_t den = (uint64_t)window_ms * (uint64_t)BOARD_FAN_TACH_PPR;
        ctx->measured_rpm = (uint32_t)(num / den);
    } else {
        ctx->measured_rpm = 0U;
    }

    if (ctx->measured_rpm > FAN_OVERSPEED_RPM_MAX) {
        ctx->fault = FAN_FAULT_TACH_OVERSPEED;
    }

    uint16_t target_duty = thermal_fan_compute_duty(temp_mc, ctx->duty_permille);
    uint32_t elapsed = now_ms - ctx->state_enter_ms;

    switch (ctx->state) {
        case FAN_STATE_OFF: {
            ctx->stall_consecutive = 0U;
            ctx->kick_retries = 0U;
            if (target_duty > FAN_DUTY_OFF) {
                ctx->duty_permille = target_duty;
                (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, ctx->duty_permille);
                ctx->state = FAN_STATE_SPINUP;
                ctx->state_enter_ms = now_ms;
            } else {
                ctx->duty_permille = FAN_DUTY_OFF;
                (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, FAN_DUTY_OFF);
            }
            break;
        }

        case FAN_STATE_SPINUP: {
            ctx->duty_permille = target_duty;
            (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, ctx->duty_permille);
            if (target_duty == FAN_DUTY_OFF) {
                ctx->state = FAN_STATE_OFF;
                ctx->state_enter_ms = now_ms;
            } else if (elapsed >= FAN_SPINUP_GRACE_MS) {
                ctx->state = FAN_STATE_RUNNING;
                ctx->state_enter_ms = now_ms;
                ctx->stall_consecutive = 0U;
            }
            break;
        }

        case FAN_STATE_RUNNING: {
            if (target_duty == FAN_DUTY_OFF) {
                ctx->duty_permille = FAN_DUTY_OFF;
                (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, FAN_DUTY_OFF);
                ctx->stall_consecutive = 0U;
                ctx->state = FAN_STATE_OFF;
                ctx->state_enter_ms = now_ms;
                break;
            }

            ctx->duty_permille = target_duty;
            (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, ctx->duty_permille);

            if (ctx->duty_permille >= 250U && ctx->measured_rpm < FAN_STALL_RPM_MIN) {
                ctx->stall_consecutive++;
                if (ctx->stall_consecutive >= FAN_STALL_SAMPLES_TRIP) {
                    ctx->fault = FAN_FAULT_STALL_DETECTED;
                    ctx->stall_consecutive = 0U;
                    if (ctx->kick_retries < FAN_MAX_KICK_RETRIES) {
                        ctx->kick_retries++;
                        ctx->duty_permille = FAN_DUTY_FULL;
                        (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, FAN_DUTY_FULL);
                        ctx->state = FAN_STATE_KICK_RETRY;
                        ctx->state_enter_ms = now_ms;
                    } else {
                        ctx->fault = FAN_FAULT_STALL_LATCHED;
                        ctx->state = FAN_STATE_FAULT_STALL;
                        ctx->state_enter_ms = now_ms;
                    }
                }
            } else {
                ctx->stall_consecutive = 0U;
                if (ctx->fault == FAN_FAULT_STALL_DETECTED) {
                    ctx->fault = FAN_FAULT_NONE;
                }
            }
            break;
        }

        case FAN_STATE_KICK_RETRY: {
            ctx->duty_permille = FAN_DUTY_FULL;
            (void)hal_pwm_set_duty_permille(BOARD_ROLE_FAN_PWM, FAN_DUTY_FULL);
            if (ctx->measured_rpm >= FAN_RECOVER_RPM_MIN) {
                ctx->fault = FAN_FAULT_NONE;
                ctx->stall_consecutive = 0U;
                ctx->state = FAN_STATE_RUNNING;
                ctx->state_enter_ms = now_ms;
            } else if (elapsed >= FAN_KICK_DURATION_MS) {
                ctx->fault = FAN_FAULT_STALL_LATCHED;
                ctx->state = FAN_STATE_FAULT_STALL;
                ctx->state_enter_ms = now_ms;
            }
            break;
        }

        case FAN_STATE_FAULT_STALL: {
            /* Keep thermal throttle alert raised; require explicit clear/power-cycle */
            ctx->thermal_throttle = true;
            if (ctx->measured_rpm >= FAN_RECOVER_RPM_MIN && target_duty == FAN_DUTY_OFF) {
                ctx->state = FAN_STATE_OFF;
                ctx->state_enter_ms = now_ms;
            }
            break;
        }
    }
#endif
}

const char *thermal_fan_state_name(fan_state_t state) {
    switch (state) {
        case FAN_STATE_OFF: return "OFF";
        case FAN_STATE_SPINUP: return "SPINUP";
        case FAN_STATE_RUNNING: return "RUNNING";
        case FAN_STATE_KICK_RETRY: return "KICK_RETRY";
        case FAN_STATE_FAULT_STALL: return "FAULT_STALL";
    }
    return "UNKNOWN";
}

const char *thermal_fan_fault_name(fan_fault_t fault) {
    switch (fault) {
        case FAN_FAULT_NONE: return "NONE";
        case FAN_FAULT_STALL_DETECTED: return "STALL_DETECTED";
        case FAN_FAULT_STALL_LATCHED: return "STALL_LATCHED";
        case FAN_FAULT_TACH_OVERSPEED: return "TACH_OVERSPEED";
        case FAN_FAULT_SENSOR_IO: return "SENSOR_IO";
    }
    return "UNKNOWN";
}

const char *thermal_fan_profile_name(thermal_profile_t profile) {
    switch (profile) {
        case THERMAL_PROFILE_ACTIVE_PWM: return "ACTIVE_PWM";
        case THERMAL_PROFILE_PASSIVE_ARMOR: return "PASSIVE_ARMOR";
    }
    return "UNKNOWN";
}
"""

PERIPHERALS_H = """/*
 * Board Peripheral Drivers (W25Q128JVSIQ, PCF85063AT, DP83848IVV, UART0/DBG_UART).
 * Freestanding C11 — contract-locked via board_contract.h.
 */

#ifndef AIFW_PERIPHERALS_H
#define AIFW_PERIPHERALS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool present;
    bool ok;
    uint32_t jedec_id;
    uint8_t status_reg1;
    bool boot_header_crc_ok;
    uint16_t boot_header_crc;
} eeprom_info_t;

typedef struct {
    bool present;
    bool ok;
    bool osc_stop_seen;
    bool osc_stop_cleared;
    bool ram_rw_ok;
    bool irq_asserted;
    uint16_t year;
    uint8_t month;
    uint8_t day;
    uint8_t hour;
    uint8_t minute;
    uint8_t second;
} rtc_info_t;

typedef struct {
    bool present;
    bool ok;
    uint16_t phy_id1;
    uint16_t phy_id2;
    uint16_t bmsr;
    uint16_t physts;
    uint16_t rbr;
    bool rmii_mode_ok;
    bool link_up;
    bool full_duplex;
    uint16_t speed_mbps;
} eth_phy_info_t;

uint16_t crc16_ccitt(const uint8_t *data, size_t len);

bool eeprom_probe_and_verify(eeprom_info_t *out);
bool rtc_probe_and_verify(rtc_info_t *out);
bool eth_phy_probe_and_verify(eth_phy_info_t *out);

bool board_uarts_init(void);
void board_dbg_puts(const char *s);
void board_dbg_put_hex32(uint32_t val);
void board_dbg_put_u32(uint32_t val);

#endif /* AIFW_PERIPHERALS_H */
"""

PERIPHERALS_C = """/*
 * Board Peripheral Drivers:
 *   - W25Q128JVSIQ SPI NOR Flash (JEDEC 0x9F, SR1 0x05, Read 0x03 + CRC16)
 *   - PCF85063AT I2C RTC (OS flag clear, RAM 0x03 R/W scratchpad, BCD time decode)
 *   - DP83848IVV RMII PHY (MDIO PHYIDR1/2, BMSR, PHYSTS, RBR RMII check)
 *   - UART0 & DBG_UART freestanding console
 */

#include "peripherals.h"
#include "board_contract.h"
#include "board_hal.h"

/* W25Q128 commands */
#define W25Q_CMD_READ_DATA       0x03U
#define W25Q_CMD_READ_SR1        0x05U
#define W25Q_CMD_READ_JEDEC_ID   0x9FU
#define W25Q_SR1_WIP_MASK        0x01U

/* DP83848 MDIO register addresses */
#define DP83848_REG_BMCR         0x00U
#define DP83848_REG_BMSR         0x01U
#define DP83848_REG_PHYIDR1      0x02U
#define DP83848_REG_PHYIDR2      0x03U
#define DP83848_REG_PHYSTS       0x10U
#define DP83848_REG_RBR          0x17U

#define DP83848_BMSR_LINK_MASK   0x0004U
#define DP83848_PHYSTS_LINK_MASK 0x0001U
#define DP83848_PHYSTS_SPD10     0x0002U
#define DP83848_PHYSTS_FDUP      0x0004U
#define DP83848_RBR_RMII_MODE    0x0020U

#if BOARD_HAS_RTC
static uint8_t bcd_to_bin(uint8_t bcd) {
    return (uint8_t)(((bcd >> 4U) * 10U) + (bcd & 0x0FU));
}
#endif

uint16_t crc16_ccitt(const uint8_t *data, size_t len) {
    uint16_t crc = 0xFFFFU;
    for (size_t i = 0U; i < len; ++i) {
        crc ^= (uint16_t)((uint16_t)data[i] << 8U);
        for (uint8_t b = 0U; b < 8U; ++b) {
            if ((crc & 0x8000U) != 0U) {
                crc = (uint16_t)((crc << 1U) ^ 0x1021U);
            } else {
                crc = (uint16_t)(crc << 1U);
            }
        }
    }
    return crc;
}

bool eeprom_probe_and_verify(eeprom_info_t *out) {
    out->present = false;
    out->ok = false;
    out->jedec_id = 0U;
    out->status_reg1 = 0xFFU;
    out->boot_header_crc_ok = false;
    out->boot_header_crc = 0U;

#if !BOARD_HAS_EEPROM
    return true;
#else
    out->present = true;
    hal_gpio_config_output(BOARD_ROLE_EEPROM_CS, true);

    /* 1. Read JEDEC ID (0x9F) */
    uint8_t tx_id[4] = { W25Q_CMD_READ_JEDEC_ID, 0x00U, 0x00U, 0x00U };
    uint8_t rx_id[4] = { 0U, 0U, 0U, 0U };
    if (hal_spi_transfer(BOARD_SPI_BUS_EEPROM, BOARD_ROLE_EEPROM_CS, tx_id, rx_id, 4U) != HAL_OK) {
        return false;
    }
    out->jedec_id = ((uint32_t)rx_id[1] << 16U) | ((uint32_t)rx_id[2] << 8U) | (uint32_t)rx_id[3];
    if (out->jedec_id != BOARD_EEPROM_JEDEC_ID) {
        return false;
    }

    /* 2. Read Status Register-1 (0x05), ensure not busy */
    uint8_t tx_sr[2] = { W25Q_CMD_READ_SR1, 0x00U };
    uint8_t rx_sr[2] = { 0U, 0U };
    if (hal_spi_transfer(BOARD_SPI_BUS_EEPROM, BOARD_ROLE_EEPROM_CS, tx_sr, rx_sr, 2U) != HAL_OK) {
        return false;
    }
    out->status_reg1 = rx_sr[1];
    if ((out->status_reg1 & W25Q_SR1_WIP_MASK) != 0U) {
        return false;
    }

    /* 3. Read 16-byte boot configuration record at address 0x000000 (14B payload + 2B CRC16) */
    uint8_t tx_rd[20];
    uint8_t rx_rd[20];
    for (size_t i = 0U; i < 20U; ++i) {
        tx_rd[i] = 0x00U;
        rx_rd[i] = 0x00U;
    }
    tx_rd[0] = W25Q_CMD_READ_DATA;
    tx_rd[1] = 0x00U;
    tx_rd[2] = 0x00U;
    tx_rd[3] = 0x00U;
    if (hal_spi_transfer(BOARD_SPI_BUS_EEPROM, BOARD_ROLE_EEPROM_CS, tx_rd, rx_rd, 20U) != HAL_OK) {
        return false;
    }

    const uint8_t *hdr = &rx_rd[4];
    uint16_t stored_crc = (uint16_t)(((uint16_t)hdr[14] << 8U) | (uint16_t)hdr[15]);
    uint16_t calc_crc = crc16_ccitt(hdr, 14U);
    out->boot_header_crc = calc_crc;
    out->boot_header_crc_ok = (stored_crc == calc_crc);
    out->ok = out->boot_header_crc_ok;
    return out->ok;
#endif
}

bool rtc_probe_and_verify(rtc_info_t *out) {
    out->present = false;
    out->ok = false;
    out->osc_stop_seen = false;
    out->osc_stop_cleared = false;
    out->ram_rw_ok = false;
    out->irq_asserted = false;
    out->year = 0U;
    out->month = 0U;
    out->day = 0U;
    out->hour = 0U;
    out->minute = 0U;
    out->second = 0U;

#if !BOARD_HAS_RTC
    return true;
#else
    out->present = true;
#if BOARD_HAS_RTC_INT
    hal_gpio_config_input(BOARD_ROLE_RTC_INT, true);
    out->irq_asserted = !hal_gpio_read(BOARD_ROLE_RTC_INT);
#endif

    /* 1. Read Control + RAM + Time registers (0x00..0x0A, 11 bytes) */
    uint8_t reg_addr = BOARD_RTC_REG_CTRL1;
    uint8_t regs[11];
    for (size_t i = 0U; i < 11U; ++i) {
        regs[i] = 0U;
    }
    if (hal_i2c_transfer(BOARD_I2C_BUS_RTC, BOARD_RTC_I2C_ADDR, &reg_addr, 1U, regs, 11U) != HAL_OK) {
        return false;
    }

    /* 2. Check & clear Oscillator Stop (OS) flag on Seconds register bit 7 */
    uint8_t sec_reg = regs[BOARD_RTC_REG_SECONDS];
    if ((sec_reg & 0x80U) != 0U) {
        out->osc_stop_seen = true;
        uint8_t clr_cmd[2] = { BOARD_RTC_REG_SECONDS, (uint8_t)(sec_reg & 0x7FU) };
        if (hal_i2c_transfer(BOARD_I2C_BUS_RTC, BOARD_RTC_I2C_ADDR, clr_cmd, 2U, NULL, 0U) != HAL_OK) {
            return false;
        }
        uint8_t sec_rd_addr = BOARD_RTC_REG_SECONDS;
        uint8_t sec_after = 0x80U;
        if (hal_i2c_transfer(BOARD_I2C_BUS_RTC, BOARD_RTC_I2C_ADDR, &sec_rd_addr, 1U, &sec_after, 1U) != HAL_OK) {
            return false;
        }
        out->osc_stop_cleared = ((sec_after & 0x80U) == 0U);
        sec_reg = sec_after;
    } else {
        out->osc_stop_cleared = true;
    }

    /* 3. RAM scratchpad byte R/W integrity check (reg 0x03) */
    uint8_t orig_ram = regs[BOARD_RTC_REG_RAM];
    uint8_t test_pattern = (uint8_t)(orig_ram ^ 0xA5U);
    if (test_pattern == 0x00U) {
        test_pattern = 0x5AU;
    }
    uint8_t wr_ram[2] = { BOARD_RTC_REG_RAM, test_pattern };
    uint8_t ram_addr = BOARD_RTC_REG_RAM;
    uint8_t rd_ram = 0U;
    if (hal_i2c_transfer(BOARD_I2C_BUS_RTC, BOARD_RTC_I2C_ADDR, wr_ram, 2U, NULL, 0U) != HAL_OK) {
        return false;
    }
    if (hal_i2c_transfer(BOARD_I2C_BUS_RTC, BOARD_RTC_I2C_ADDR, &ram_addr, 1U, &rd_ram, 1U) != HAL_OK) {
        return false;
    }
    out->ram_rw_ok = (rd_ram == test_pattern);
    /* Restore original RAM value */
    uint8_t restore_ram[2] = { BOARD_RTC_REG_RAM, orig_ram };
    (void)hal_i2c_transfer(BOARD_I2C_BUS_RTC, BOARD_RTC_I2C_ADDR, restore_ram, 2U, NULL, 0U);

    /* 4. Decode BCD calendar fields */
    out->second = bcd_to_bin((uint8_t)(sec_reg & 0x7FU));
    out->minute = bcd_to_bin((uint8_t)(regs[5] & 0x7FU));
    out->hour   = bcd_to_bin((uint8_t)(regs[6] & 0x3FU));
    out->day    = bcd_to_bin((uint8_t)(regs[7] & 0x3FU));
    out->month  = bcd_to_bin((uint8_t)(regs[9] & 0x1FU));
    out->year   = (uint16_t)(2000U + (uint16_t)bcd_to_bin(regs[10]));

    out->ok = out->osc_stop_cleared && out->ram_rw_ok &&
              (out->month >= 1U && out->month <= 12U) &&
              (out->day >= 1U && out->day <= 31U) &&
              (out->second < 60U && out->minute < 60U && out->hour < 24U);
    return out->ok;
#endif
}

bool eth_phy_probe_and_verify(eth_phy_info_t *out) {
    out->present = false;
    out->ok = false;
    out->phy_id1 = 0U;
    out->phy_id2 = 0U;
    out->bmsr = 0U;
    out->physts = 0U;
    out->rbr = 0U;
    out->rmii_mode_ok = false;
    out->link_up = false;
    out->full_duplex = false;
    out->speed_mbps = 0U;

#if !BOARD_HAS_ETH_PHY
    return true;
#else
    out->present = true;
    if (hal_mdio_read(BOARD_ETH_PHY_ADDR, DP83848_REG_PHYIDR1, &out->phy_id1) != HAL_OK) {
        return false;
    }
    if (hal_mdio_read(BOARD_ETH_PHY_ADDR, DP83848_REG_PHYIDR2, &out->phy_id2) != HAL_OK) {
        return false;
    }
    if (out->phy_id1 != BOARD_ETH_PHY_ID1 ||
        (out->phy_id2 & BOARD_ETH_PHY_ID2_MASK) != BOARD_ETH_PHY_ID2) {
        return false;
    }

    if (hal_mdio_read(BOARD_ETH_PHY_ADDR, DP83848_REG_BMSR, &out->bmsr) != HAL_OK) {
        return false;
    }
    if (hal_mdio_read(BOARD_ETH_PHY_ADDR, DP83848_REG_PHYSTS, &out->physts) != HAL_OK) {
        return false;
    }
    if (hal_mdio_read(BOARD_ETH_PHY_ADDR, DP83848_REG_RBR, &out->rbr) != HAL_OK) {
        return false;
    }

    out->rmii_mode_ok = ((out->rbr & DP83848_RBR_RMII_MODE) != 0U);
    out->link_up = ((out->bmsr & DP83848_BMSR_LINK_MASK) != 0U) &&
                   ((out->physts & DP83848_PHYSTS_LINK_MASK) != 0U);
    out->full_duplex = ((out->physts & DP83848_PHYSTS_FDUP) != 0U);
    out->speed_mbps = ((out->physts & DP83848_PHYSTS_SPD10) != 0U) ? 10U : 100U;
    out->ok = out->rmii_mode_ok;
    return out->ok;
#endif
}

bool board_uarts_init(void) {
    bool ok = true;
#if BOARD_HAS_UART0
    if (hal_uart_init(BOARD_UART_ID_UART0, BOARD_UART_DEFAULT_BAUD, BOARD_PRIMARY_CLK_HZ) != HAL_OK) {
        ok = false;
    }
#endif
#if BOARD_HAS_DBG_UART
    if (hal_uart_init(BOARD_UART_ID_DBG, BOARD_UART_DEFAULT_BAUD, BOARD_PRIMARY_CLK_HZ) != HAL_OK) {
        ok = false;
    }
#endif
    return ok;
}

void board_dbg_puts(const char *s) {
#if BOARD_HAS_DBG_UART
    if (s == NULL) {
        return;
    }
    size_t len = 0U;
    while (s[len] != '\\0') {
        len++;
    }
    (void)hal_uart_write(BOARD_UART_ID_DBG, (const uint8_t *)s, len);
#else
    (void)s;
#endif
}

void board_dbg_put_hex32(uint32_t val) {
    static const char hex[] = "0123456789ABCDEF";
    char buf[11];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 0; i < 8; ++i) {
        buf[2 + i] = hex[(val >> ((7 - i) * 4)) & 0x0FU];
    }
    buf[10] = '\\0';
    board_dbg_puts(buf);
}

void board_dbg_put_u32(uint32_t val) {
    char tmp[12];
    char out[12];
    size_t n = 0U;
    if (val == 0U) {
        board_dbg_puts("0");
        return;
    }
    while (val > 0U && n < 10U) {
        tmp[n++] = (char)('0' + (val % 10U));
        val /= 10U;
    }
    for (size_t i = 0U; i < n; ++i) {
        out[i] = tmp[n - 1U - i];
    }
    out[n] = '\\0';
    board_dbg_puts(out);
}
"""

BOARD_FIRMWARE_H = """/*
 * Top-Level Board Boot, Contract Verification & POST Orchestrator.
 */

#ifndef AIFW_BOARD_FIRMWARE_H
#define AIFW_BOARD_FIRMWARE_H

#include <stdbool.h>
#include <stdint.h>

#include "peripherals.h"
#include "power_seq.h"
#include "thermal_fan.h"

typedef struct {
    bool contract_hash_ok;
    bool power_seq_ok;
    bool uarts_ok;
    bool eeprom_ok;
    bool rtc_ok;
    bool eth_phy_ok;
    bool fan_init_ok;
    bool overall_pass;
    uint32_t post_mask;
    eeprom_info_t eeprom;
    rtc_info_t rtc;
    eth_phy_info_t eth_phy;
} board_post_report_t;

typedef struct {
    pwr_seq_ctx_t pwr;
    thermal_fan_ctx_t fan;
    board_post_report_t post;
} board_runtime_t;

#define POST_BIT_CONTRACT   (1UL << 0U)
#define POST_BIT_POWER_SEQ  (1UL << 1U)
#define POST_BIT_UARTS      (1UL << 2U)
#define POST_BIT_EEPROM     (1UL << 3U)
#define POST_BIT_RTC        (1UL << 4U)
#define POST_BIT_ETH_PHY    (1UL << 5U)
#define POST_BIT_FAN        (1UL << 6U)

bool board_contract_verify(void);
void board_firmware_init(board_runtime_t *rt, uint32_t now_ms);
bool board_run_post(board_runtime_t *rt, void (*advance_ms_cb)(uint32_t step_ms));
void board_firmware_tick(board_runtime_t *rt, uint32_t now_ms);

#endif /* AIFW_BOARD_FIRMWARE_H */
"""

MAIN_C = """/*
 * Board Boot & Power-On Self-Test (POST) Entry Module.
 * Freestanding C11 — compiles cleanly with `-ffreestanding -Wall -Wextra -Werror`.
 */

#include "board_firmware.h"
#include "board_contract.h"
#include "board_hal.h"

static bool contract_str_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    uint8_t diff = 0U;
    size_t i = 0U;
    for (; i < 64U; ++i) {
        if (a[i] == '\\0' || b[i] == '\\0') {
            return false;
        }
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0U) && (a[64] == '\\0') && (b[64] == '\\0');
}

bool board_contract_verify(void) {
    return contract_str_eq(BOARD_CONTRACT_SHA256, hal_board_contract_sha256());
}

void board_firmware_init(board_runtime_t *rt, uint32_t now_ms) {
    rt->post.contract_hash_ok = false;
    rt->post.power_seq_ok = false;
    rt->post.uarts_ok = false;
    rt->post.eeprom_ok = false;
    rt->post.rtc_ok = false;
    rt->post.eth_phy_ok = false;
    rt->post.fan_init_ok = false;
    rt->post.overall_pass = false;
    rt->post.post_mask = 0U;

    power_seq_init(&rt->pwr, now_ms);
    (void)thermal_fan_init(&rt->fan, now_ms);
}

bool board_run_post(board_runtime_t *rt, void (*advance_ms_cb)(uint32_t step_ms)) {
    uint32_t now = hal_millis();
    board_firmware_init(rt, now);

    /* 1. Verify runtime SHA256 contract lock before touching hardware */
    rt->post.contract_hash_ok = board_contract_verify();
    if (!rt->post.contract_hash_ok) {
        power_seq_force_fault(&rt->pwr, PWR_FAULT_CONTRACT_MISMATCH, hal_millis());
        return false;
    }
    rt->post.post_mask |= POST_BIT_CONTRACT;

    /* 2. Power rail bring-up sequence */
    power_seq_start(&rt->pwr, hal_millis());
    for (uint32_t i = 0U; i < 100U; ++i) {
        power_seq_step(&rt->pwr, hal_millis());
        if (rt->pwr.state == PWR_STATE_RUNNING ||
            rt->pwr.state == PWR_STATE_FAULT_TIMEOUT ||
            rt->pwr.state == PWR_STATE_FAULT_BROWNOUT) {
            break;
        }
        if (advance_ms_cb != NULL) {
            advance_ms_cb(2U);
        }
    }
    rt->post.power_seq_ok = (rt->pwr.state == PWR_STATE_RUNNING);
    if (!rt->post.power_seq_ok) {
        return false;
    }
    rt->post.post_mask |= POST_BIT_POWER_SEQ;

    /* 3. UART0 & Debug UART console */
    rt->post.uarts_ok = board_uarts_init();
    if (rt->post.uarts_ok) {
        rt->post.post_mask |= POST_BIT_UARTS;
        board_dbg_puts("[POST] AI-FW Boot: ");
        board_dbg_puts(BOARD_CONTRACT_NAME);
        board_dbg_puts(" MCU=");
        board_dbg_puts(BOARD_MCU_MPN);
        board_dbg_puts("\\n");
    }

    /* 4. W25Q128 SPI NOR EEPROM probe */
    rt->post.eeprom_ok = eeprom_probe_and_verify(&rt->post.eeprom);
    if (rt->post.eeprom_ok) {
        rt->post.post_mask |= POST_BIT_EEPROM;
        board_dbg_puts("[POST] EEPROM JEDEC=");
        board_dbg_put_hex32(rt->post.eeprom.jedec_id);
        board_dbg_puts(" OK\\n");
    }

    /* 5. PCF85063AT I2C RTC probe */
    rt->post.rtc_ok = rtc_probe_and_verify(&rt->post.rtc);
    if (rt->post.rtc_ok) {
        rt->post.post_mask |= POST_BIT_RTC;
        board_dbg_puts("[POST] RTC PCF85063AT YEAR=");
        board_dbg_put_u32(rt->post.rtc.year);
        board_dbg_puts(" OK\\n");
    }

    /* 6. DP83848IVV RMII PHY probe */
    rt->post.eth_phy_ok = eth_phy_probe_and_verify(&rt->post.eth_phy);
    if (rt->post.eth_phy_ok) {
        rt->post.post_mask |= POST_BIT_ETH_PHY;
        board_dbg_puts("[POST] ETH PHY ID1=");
        board_dbg_put_hex32(rt->post.eth_phy.phy_id1);
        board_dbg_puts(" SPEED=");
        board_dbg_put_u32(rt->post.eth_phy.speed_mbps);
        board_dbg_puts("M OK\\n");
    }

    /* 7. Thermal fan PWM/TACH init */
    rt->post.fan_init_ok = thermal_fan_init(&rt->fan, hal_millis());
    if (rt->post.fan_init_ok) {
        rt->post.post_mask |= POST_BIT_FAN;
        board_dbg_puts("[POST] FAN PWM=");
        board_dbg_put_u32(rt->fan.pwm_freq_hz);
        board_dbg_puts("Hz OK\\n");
    }

    rt->post.overall_pass =
        rt->post.contract_hash_ok &&
        rt->post.power_seq_ok &&
        rt->post.uarts_ok &&
        rt->post.eeprom_ok &&
        rt->post.rtc_ok &&
        rt->post.eth_phy_ok &&
        rt->post.fan_init_ok;
    return rt->post.overall_pass;
}

void board_firmware_tick(board_runtime_t *rt, uint32_t now_ms) {
    power_seq_step(&rt->pwr, now_ms);
    if (rt->pwr.state == PWR_STATE_RUNNING) {
        thermal_fan_step(&rt->fan, now_ms);
    }
}
"""

VHIL_HAL_H = """/*
 * Register / Bus-Level Virtual Hardware-in-the-Loop (VHIL) Board Plant Simulator.
 * All virtual pin bindings reference board_contract.h exclusively.
 */

#ifndef AIFW_VHIL_HAL_H
#define AIFW_VHIL_HAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "board_contract.h"
#include "board_hal.h"

#define VHIL_GPIO_SLOTS      (BOARD_MCU_TOTAL_PINS + 1U)
#define VHIL_UART_BUF_SIZE   1024U
#define VHIL_FLASH_SIZE      64U

typedef struct {
    uint32_t now_ms;
    bool gpio_level[VHIL_GPIO_SLOTS];
    bool gpio_is_output[VHIL_GPIO_SLOTS];

    /* Power rails & fault injection knobs */
    bool vin_5v0_present;
    bool fault_pg_3v3_stuck_low;
    bool fault_pg_1v1_stuck_low;
    bool btn_pressed_active;
    uint32_t v3v3_ramp_ms;
    uint32_t v1v1_ramp_ms;
    uint32_t v1v8_en_ms;

    /* Fan & thermal plant */
    int32_t soc_temp_mc;
    uint32_t fan_pwm_freq_hz;
    uint16_t fan_pwm_duty_permille;
    uint32_t fan_actual_rpm;
    bool fault_fan_stalled;
    uint32_t tach_window_ms;

    /* Virtual W25Q128JVSIQ SPI Flash */
    uint8_t flash_mem[VHIL_FLASH_SIZE];
    uint8_t flash_sr1;
    bool fault_flash_bad_id;

    /* Virtual PCF85063AT I2C RTC register file (0x00..0x11) */
    uint8_t rtc_regs[18];
    bool fault_rtc_nack;

    /* Virtual DP83848IVV MDIO register file (0x00..0x1F) */
    uint16_t phy_regs[32];
    bool fault_phy_bad_id;

    /* Virtual UART capture */
    uint32_t uart_baud[2];
    char dbg_uart_log[VHIL_UART_BUF_SIZE];
    size_t dbg_uart_len;

    /* Contract hash override (for negative runtime tests) */
    const char *contract_sha256_override;
} vhil_plant_t;

void vhil_reset(vhil_plant_t *plant);
void vhil_advance_ms(uint32_t delta_ms);
vhil_plant_t *vhil_get_plant(void);

#endif /* AIFW_VHIL_HAL_H */
"""

VHIL_HAL_C = """/*
 * Register / Bus-Level Virtual Hardware-in-the-Loop (VHIL) Simulator Implementation.
 * Zero hardcoded pin numbers — binds strictly via BOARD_PIN_* / BOARD_SIG_*.
 */

#include "vhil_hal.h"
#include "peripherals.h"

#include <string.h>

static vhil_plant_t g_plant;

static void vhil_update_rails(void) {
#if BOARD_HAS_PG_3V3
    bool pg3v3 = g_plant.vin_5v0_present &&
                 !g_plant.fault_pg_3v3_stuck_low &&
                 (g_plant.now_ms >= g_plant.v3v3_ramp_ms);
    g_plant.gpio_level[BOARD_PIN_PG_3V3] = pg3v3;
#endif

#if BOARD_HAS_EN_1V8
    bool en1v8 = g_plant.gpio_level[BOARD_PIN_EN_1V8];
    if (en1v8 && g_plant.v1v8_en_ms == 0U && g_plant.now_ms > 0U) {
        g_plant.v1v8_en_ms = g_plant.now_ms;
    }
#endif

#if BOARD_HAS_PG_1V1
    bool pg1v1 = g_plant.vin_5v0_present &&
                 !g_plant.fault_pg_1v1_stuck_low &&
                 (g_plant.now_ms >= g_plant.v1v1_ramp_ms);
    g_plant.gpio_level[BOARD_PIN_PG_1V1] = pg1v1;
#endif

#if BOARD_HAS_PWR_BTN
    /* Active-low switch: HIGH when released (pulled up by R_PWR_PU), LOW when pressed */
    g_plant.gpio_level[BOARD_PIN_PWR_BTN_N] = !g_plant.btn_pressed_active;
#endif

#if BOARD_HAS_RTC && BOARD_HAS_RTC_INT
    /* Active-low RTC interrupt idle HIGH */
    g_plant.gpio_level[BOARD_ROLE_RTC_INT.raw] = true;
#endif
}

static void vhil_update_fan_plant(uint32_t delta_ms) {
    (void)delta_ms;
    if (g_plant.fault_fan_stalled) {
        g_plant.fan_actual_rpm = 0U;
        return;
    }
    /* Linearized brushless 5V PWM fan curve: 0..1000 permille -> 0..6000 RPM */
    uint32_t target_rpm = (uint32_t)g_plant.fan_pwm_duty_permille * 6U;
    if (g_plant.fan_actual_rpm < target_rpm) {
        uint32_t diff = target_rpm - g_plant.fan_actual_rpm;
        uint32_t step = (diff > 600U) ? (diff / 2U) : diff;
        g_plant.fan_actual_rpm += step;
    } else if (g_plant.fan_actual_rpm > target_rpm) {
        uint32_t diff = g_plant.fan_actual_rpm - target_rpm;
        uint32_t step = (diff > 600U) ? (diff / 2U) : diff;
        g_plant.fan_actual_rpm -= step;
    }
}

void vhil_reset(vhil_plant_t *plant) {
    memset(plant, 0, sizeof(*plant));
    plant->vin_5v0_present = true;
    plant->v3v3_ramp_ms = 4U;
    plant->v1v1_ramp_ms = 6U;
    plant->soc_temp_mc = 35000;
    plant->tach_window_ms = 500U;

    /* Initialize virtual W25Q128 boot header at 0x000000 with valid CRC16 */
    const uint8_t magic[14] = {
        'A', 'I', 'F', 'W', 'B', 'O', 'O', 'T', 0x01U, 0x00U, 0x52U, 0x50U, 0x35U, 0x08U
    };
    memcpy(plant->flash_mem, magic, 14U);
    uint16_t crc = crc16_ccitt(magic, 14U);
    plant->flash_mem[14] = (uint8_t)(crc >> 8U);
    plant->flash_mem[15] = (uint8_t)(crc & 0xFFU);
    plant->flash_sr1 = 0x00U;

    /* Initialize virtual PCF85063AT RTC registers (2026-12-25 15:35:42, OS bit=1 on cold boot) */
    plant->rtc_regs[0x00] = 0x00U; /* Control_1 */
    plant->rtc_regs[0x01] = 0x00U; /* Control_2 */
    plant->rtc_regs[0x02] = 0x00U; /* Offset */
    plant->rtc_regs[0x03] = 0x3CU; /* RAM_byte */
    plant->rtc_regs[0x04] = 0x80U | 0x42U; /* Seconds=42 BCD + OS=1 */
    plant->rtc_regs[0x05] = 0x35U; /* Minutes=35 BCD */
    plant->rtc_regs[0x06] = 0x15U; /* Hours=15 BCD */
    plant->rtc_regs[0x07] = 0x25U; /* Days=25 BCD */
    plant->rtc_regs[0x08] = 0x05U; /* Weekdays=Friday */
    plant->rtc_regs[0x09] = 0x12U; /* Months=12 BCD */
    plant->rtc_regs[0x0A] = 0x26U; /* Years=26 (2026) BCD */

    /* Initialize virtual DP83848IVV MDIO registers */
    plant->phy_regs[0x00] = 0x3100U; /* BMCR: 100M, Auto-Neg, Full-Duplex */
    plant->phy_regs[0x01] = 0x786DU; /* BMSR: Link Up + AN Complete */
#if BOARD_HAS_ETH_PHY
    plant->phy_regs[0x02] = BOARD_ETH_PHY_ID1;
    plant->phy_regs[0x03] = BOARD_ETH_PHY_ID2;
#else
    plant->phy_regs[0x02] = 0x2000U;
    plant->phy_regs[0x03] = 0x5C90U;
#endif
    plant->phy_regs[0x10] = 0x0015U; /* PHYSTS: Link Up, 100Mbps, Full-Duplex */
    plant->phy_regs[0x17] = 0x0021U; /* RBR: RMII mode enabled (bit 5 = 1) */

    g_plant = *plant;
    vhil_update_rails();
}

vhil_plant_t *vhil_get_plant(void) {
    return &g_plant;
}

void vhil_advance_ms(uint32_t delta_ms) {
    g_plant.now_ms += delta_ms;
    vhil_update_rails();
    vhil_update_fan_plant(delta_ms);
}

/* ==================== HAL Implementation ==================== */

void hal_gpio_config_input(board_pin_t pin, bool pull_up) {
    if (pin.raw < VHIL_GPIO_SLOTS) {
        g_plant.gpio_is_output[pin.raw] = false;
        if (pull_up) {
            g_plant.gpio_level[pin.raw] = true;
        }
        vhil_update_rails();
    }
}

void hal_gpio_config_output(board_pin_t pin, bool init_high) {
    if (pin.raw < VHIL_GPIO_SLOTS) {
        g_plant.gpio_is_output[pin.raw] = true;
        g_plant.gpio_level[pin.raw] = init_high;
        vhil_update_rails();
    }
}

bool hal_gpio_read(board_pin_t pin) {
    vhil_update_rails();
    if (pin.raw < VHIL_GPIO_SLOTS) {
        return g_plant.gpio_level[pin.raw];
    }
    return false;
}

void hal_gpio_write(board_pin_t pin, bool high) {
    if (pin.raw < VHIL_GPIO_SLOTS) {
        g_plant.gpio_level[pin.raw] = high;
        vhil_update_rails();
    }
}

hal_status_t hal_pwm_init(board_pin_t pin, uint32_t freq_hz) {
#if BOARD_HAS_FAN
    if (pin.raw != BOARD_ROLE_FAN_PWM.raw || freq_hz == 0U) {
        return HAL_ERR_INVALID;
    }
    g_plant.fan_pwm_freq_hz = freq_hz;
    g_plant.fan_pwm_duty_permille = 0U;
    return HAL_OK;
#else
    (void)pin;
    (void)freq_hz;
    return HAL_ERR_UNSUPPORTED;
#endif
}

hal_status_t hal_pwm_set_duty_permille(board_pin_t pin, uint16_t permille) {
#if BOARD_HAS_FAN
    if (pin.raw != BOARD_ROLE_FAN_PWM.raw || permille > 1000U) {
        return HAL_ERR_INVALID;
    }
    g_plant.fan_pwm_duty_permille = permille;
    return HAL_OK;
#else
    (void)pin;
    (void)permille;
    return HAL_ERR_UNSUPPORTED;
#endif
}

hal_status_t hal_tach_read_pulses(board_pin_t pin, uint32_t *out_pulses, uint32_t *out_window_ms) {
#if BOARD_HAS_FAN
    if (pin.raw != BOARD_ROLE_FAN_TACH.raw || out_pulses == NULL || out_window_ms == NULL) {
        return HAL_ERR_INVALID;
    }
    uint32_t win = g_plant.tach_window_ms;
    /* pulses = rpm * PPR * window_ms / 60000 */
    uint64_t pulses = ((uint64_t)g_plant.fan_actual_rpm * (uint64_t)BOARD_FAN_TACH_PPR * (uint64_t)win) / 60000ULL;
    *out_pulses = (uint32_t)pulses;
    *out_window_ms = win;
    return HAL_OK;
#else
    (void)pin;
    (void)out_pulses;
    (void)out_window_ms;
    return HAL_ERR_UNSUPPORTED;
#endif
}

hal_status_t hal_thermal_read_millicelsius(int32_t *out_mc) {
    if (out_mc == NULL) {
        return HAL_ERR_INVALID;
    }
    *out_mc = g_plant.soc_temp_mc;
    return HAL_OK;
}

hal_status_t hal_i2c_transfer(
    uint8_t bus_id,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    uint8_t *rx,
    size_t rx_len
) {
#if BOARD_HAS_RTC
    if (bus_id != BOARD_I2C_BUS_RTC || addr7 != BOARD_RTC_I2C_ADDR) {
        return HAL_ERR_NACK;
    }
    if (g_plant.fault_rtc_nack) {
        return HAL_ERR_NACK;
    }
    if (tx == NULL || tx_len == 0U) {
        return HAL_ERR_INVALID;
    }
    uint8_t reg = tx[0];
    if (reg >= sizeof(g_plant.rtc_regs)) {
        return HAL_ERR_INVALID;
    }
    /* Write bytes after register pointer */
    for (size_t i = 1U; i < tx_len; ++i) {
        if ((size_t)reg + (i - 1U) < sizeof(g_plant.rtc_regs)) {
            g_plant.rtc_regs[(size_t)reg + (i - 1U)] = tx[i];
        }
    }
    /* Read requested bytes starting at register pointer */
    if (rx != NULL && rx_len > 0U) {
        for (size_t i = 0U; i < rx_len; ++i) {
            rx[i] = ((size_t)reg + i < sizeof(g_plant.rtc_regs))
                        ? g_plant.rtc_regs[(size_t)reg + i]
                        : 0xFFU;
        }
    }
    return HAL_OK;
#else
    (void)bus_id; (void)addr7; (void)tx; (void)tx_len; (void)rx; (void)rx_len;
    return HAL_ERR_UNSUPPORTED;
#endif
}

hal_status_t hal_spi_transfer(
    uint8_t bus_id,
    board_pin_t cs_pin,
    const uint8_t *tx,
    uint8_t *rx,
    size_t len
) {
#if BOARD_HAS_EEPROM
    if (bus_id != BOARD_SPI_BUS_EEPROM || cs_pin.raw != BOARD_ROLE_EEPROM_CS.raw) {
        return HAL_ERR_INVALID;
    }
    if (tx == NULL || rx == NULL || len == 0U) {
        return HAL_ERR_INVALID;
    }
    hal_gpio_write(cs_pin, false);
    memset(rx, 0xFF, len);

    uint8_t cmd = tx[0];
    if (cmd == 0x9FU && len >= 4U) {
        uint32_t jedec = g_plant.fault_flash_bad_id ? 0x000000UL : BOARD_EEPROM_JEDEC_ID;
        rx[0] = 0x00U;
        rx[1] = (uint8_t)((jedec >> 16U) & 0xFFU);
        rx[2] = (uint8_t)((jedec >> 8U) & 0xFFU);
        rx[3] = (uint8_t)(jedec & 0xFFU);
    } else if (cmd == 0x05U && len >= 2U) {
        rx[0] = 0x00U;
        rx[1] = g_plant.flash_sr1;
    } else if (cmd == 0x03U && len >= 4U) {
        uint32_t addr = ((uint32_t)tx[1] << 16U) | ((uint32_t)tx[2] << 8U) | (uint32_t)tx[3];
        for (size_t i = 4U; i < len; ++i) {
            uint32_t off = addr + (uint32_t)(i - 4U);
            rx[i] = (off < VHIL_FLASH_SIZE) ? g_plant.flash_mem[off] : 0xFFU;
        }
    }

    hal_gpio_write(cs_pin, true);
    return HAL_OK;
#else
    (void)bus_id; (void)cs_pin; (void)tx; (void)rx; (void)len;
    return HAL_ERR_UNSUPPORTED;
#endif
}

hal_status_t hal_mdio_read(uint8_t phy_addr, uint8_t reg_addr, uint16_t *out_val) {
#if BOARD_HAS_ETH_PHY
    if (phy_addr != BOARD_ETH_PHY_ADDR || reg_addr >= 32U || out_val == NULL) {
        return HAL_ERR_INVALID;
    }
    if (g_plant.fault_phy_bad_id && (reg_addr == 0x02U || reg_addr == 0x03U)) {
        *out_val = 0xFFFFU;
        return HAL_OK;
    }
    *out_val = g_plant.phy_regs[reg_addr];
    return HAL_OK;
#else
    (void)phy_addr; (void)reg_addr; (void)out_val;
    return HAL_ERR_UNSUPPORTED;
#endif
}

hal_status_t hal_mdio_write(uint8_t phy_addr, uint8_t reg_addr, uint16_t val) {
#if BOARD_HAS_ETH_PHY
    if (phy_addr != BOARD_ETH_PHY_ADDR || reg_addr >= 32U) {
        return HAL_ERR_INVALID;
    }
    g_plant.phy_regs[reg_addr] = val;
    return HAL_OK;
#else
    (void)phy_addr; (void)reg_addr; (void)val;
    return HAL_ERR_UNSUPPORTED;
#endif
}

hal_status_t hal_uart_init(uint8_t uart_id, uint32_t baud_hz, uint32_t refclk_hz) {
    if (uart_id >= 2U || baud_hz == 0U || refclk_hz == 0U) {
        return HAL_ERR_INVALID;
    }
    g_plant.uart_baud[uart_id] = baud_hz;
    return HAL_OK;
}

hal_status_t hal_uart_write(uint8_t uart_id, const uint8_t *buf, size_t len) {
    if (uart_id >= 2U || buf == NULL) {
        return HAL_ERR_INVALID;
    }
    if (uart_id == BOARD_UART_ID_DBG) {
        for (size_t i = 0U; i < len; ++i) {
            if (g_plant.dbg_uart_len + 1U < VHIL_UART_BUF_SIZE) {
                g_plant.dbg_uart_log[g_plant.dbg_uart_len++] = (char)buf[i];
                g_plant.dbg_uart_log[g_plant.dbg_uart_len] = '\\0';
            }
        }
    }
    return HAL_OK;
}

uint32_t hal_millis(void) {
    return g_plant.now_ms;
}

const char *hal_board_contract_sha256(void) {
    if (g_plant.contract_sha256_override != NULL) {
        return g_plant.contract_sha256_override;
    }
    return BOARD_CONTRACT_SHA256;
}
"""

VHIL_RUNNER_C = """/*
 * Automated Register/Bus-Level VHIL Closed-Loop Acceptance Testbench.
 * Executes 8 end-to-end scenarios (normal bring-up, peripheral ID readback,
 * thermal fan step response, fan stall fault injection, brownout fault injection,
 * long-press power-button shutdown, startup PG timeout, and passive CNC armor SKU)
 * and prints structured JSON.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include "board_contract.h"
#include "board_firmware.h"
#include "vhil_hal.h"

static void print_json_escaped(const char *s) {
    putchar('"');
    for (; s != NULL && *s != '\\0'; ++s) {
        if (*s == '"') {
            fputs("\\\\\\"", stdout);
        } else if (*s == '\\\\') {
            fputs("\\\\\\\\", stdout);
        } else if (*s == '\\n') {
            fputs("\\\\n", stdout);
        } else if (*s == '\\r') {
            fputs("\\\\r", stdout);
        } else {
            putchar(*s);
        }
    }
    putchar('"');
}

int main(void) {
    vhil_plant_t init_plant;
    board_runtime_t rt;
    int passed_count = 0;
    const int total_scenarios = 8;

    printf("{\\n");
    printf("  \\"board_name\\": \\"%s\\",\\n", BOARD_CONTRACT_NAME);
    printf("  \\"mcu_mpn\\": \\"%s\\",\\n", BOARD_MCU_MPN);
    printf("  \\"contract_sha256\\": \\"%s\\",\\n", BOARD_CONTRACT_SHA256);
    printf("  \\"scenarios\\": [\\n");

    /* ==================== Scenario 1: Boot Power Sequence ==================== */
    vhil_reset(&init_plant);
    bool post_ok = board_run_post(&rt, vhil_advance_ms);
#if BOARD_HAS_POWER_SEQ
    bool s1_order_ok =
        (rt.pwr.t_3v3_ok_ms <= rt.pwr.t_1v8_en_ms) &&
        (rt.pwr.t_1v8_en_ms <= rt.pwr.t_1v1_ok_ms) &&
        (rt.pwr.t_1v1_ok_ms <= rt.pwr.t_running_ms);
    bool s1_pass = post_ok && (rt.pwr.state == PWR_STATE_RUNNING) &&
                   rt.pwr.en_1v8_asserted && rt.pwr.resets_released &&
                   rt.pwr.led_act_on && s1_order_ok;
#else
    bool s1_pass = post_ok && (rt.pwr.state == PWR_STATE_RUNNING);
#endif
    if (s1_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"boot_power_sequence\\",\\n");
    printf("      \\"passed\\": %s,\\n", s1_pass ? "true" : "false");
    printf("      \\"state\\": \\"%s\\",\\n", power_seq_state_name(rt.pwr.state));
    printf("      \\"t_3v3_ok_ms\\": %u, \\"t_1v8_en_ms\\": %u, \\"t_1v1_ok_ms\\": %u, \\"t_running_ms\\": %u,\\n",
           rt.pwr.t_3v3_ok_ms, rt.pwr.t_1v8_en_ms, rt.pwr.t_1v1_ok_ms, rt.pwr.t_running_ms);
    printf("      \\"en_1v8\\": %s, \\"resets_released\\": %s, \\"led_act\\": %s\\n",
           rt.pwr.en_1v8_asserted ? "true" : "false",
           rt.pwr.resets_released ? "true" : "false",
           rt.pwr.led_act_on ? "true" : "false");
    printf("    },\\n");

    /* ==================== Scenario 2: Peripheral ID Readback ==================== */
    vhil_plant_t *pl = vhil_get_plant();
    bool s2_pass = rt.post.contract_hash_ok && rt.post.uarts_ok &&
                   rt.post.eeprom_ok && rt.post.rtc_ok && rt.post.eth_phy_ok;
    if (s2_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"peripheral_id_readback\\",\\n");
    printf("      \\"passed\\": %s,\\n", s2_pass ? "true" : "false");
    printf("      \\"eeprom_jedec_id\\": \\"0x%06X\\", \\"eeprom_crc_ok\\": %s,\\n",
           (unsigned)rt.post.eeprom.jedec_id, rt.post.eeprom.boot_header_crc_ok ? "true" : "false");
    printf("      \\"rtc_ram_rw_ok\\": %s, \\"rtc_os_cleared\\": %s, \\"rtc_timestamp\\": \\"%04u-%02u-%02uT%02u:%02u:%02u\\",\\n",
           rt.post.rtc.ram_rw_ok ? "true" : "false",
           rt.post.rtc.osc_stop_cleared ? "true" : "false",
           (unsigned)rt.post.rtc.year, (unsigned)rt.post.rtc.month, (unsigned)rt.post.rtc.day,
           (unsigned)rt.post.rtc.hour, (unsigned)rt.post.rtc.minute, (unsigned)rt.post.rtc.second);
    printf("      \\"eth_phy_id1\\": \\"0x%04X\\", \\"eth_phy_id2\\": \\"0x%04X\\", \\"eth_rmii_ok\\": %s, \\"eth_link_up\\": %s, \\"eth_speed_mbps\\": %u,\\n",
           (unsigned)rt.post.eth_phy.phy_id1, (unsigned)rt.post.eth_phy.phy_id2,
           rt.post.eth_phy.rmii_mode_ok ? "true" : "false",
           rt.post.eth_phy.link_up ? "true" : "false",
           (unsigned)rt.post.eth_phy.speed_mbps);
    printf("      \\"dbg_uart_bytes\\": %u, \\"dbg_uart_log\\": ", (unsigned)pl->dbg_uart_len);
    print_json_escaped(pl->dbg_uart_log);
    printf("\\n    },\\n");

    /* ==================== Scenario 3: Thermal Fan Step Response ==================== */
    const int32_t temps[6] = { 35000, 48000, 60000, 70000, 80000, 40000 };
    uint16_t obs_duty[6] = { 0 };
    uint32_t obs_rpm[6] = { 0 };
    bool s3_pass = true;
#if BOARD_HAS_FAN
    const uint16_t exp_duty[6] = { 0U, 300U, 550U, 800U, 1000U, 0U };
    for (int i = 0; i < 6; ++i) {
        pl->soc_temp_mc = temps[i];
        for (int t = 0; t < 6; ++t) {
            vhil_advance_ms(500U);
            board_firmware_tick(&rt, hal_millis());
        }
        obs_duty[i] = rt.fan.duty_permille;
        obs_rpm[i] = rt.fan.measured_rpm;
        if (obs_duty[i] != exp_duty[i]) {
            s3_pass = false;
        }
        if (exp_duty[i] > 0U && obs_rpm[i] < 1000U) {
            s3_pass = false;
        }
        if (exp_duty[i] == 0U && obs_rpm[i] != 0U) {
            s3_pass = false;
        }
    }
    if (pl->fan_pwm_freq_hz != BOARD_FAN_PWM_FREQ_HZ) {
        s3_pass = false;
    }
#endif
    if (s3_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"thermal_fan_step_response\\",\\n");
    printf("      \\"passed\\": %s,\\n", s3_pass ? "true" : "false");
    printf("      \\"pwm_freq_hz\\": %u,\\n", pl->fan_pwm_freq_hz);
    printf("      \\"steps\\": [");
    for (int i = 0; i < 6; ++i) {
        printf("{\\"temp_c\\": %d, \\"duty_permille\\": %u, \\"rpm\\": %u}%s",
               (int)(temps[i] / 1000), (unsigned)obs_duty[i], obs_rpm[i],
               (i < 5) ? ", " : "");
    }
    printf("]\\n");
    printf("    },\\n");

    /* ==================== Scenario 4: Fan Stall Fault Injection ==================== */
    bool s4_pass = true;
#if BOARD_HAS_FAN
    pl->soc_temp_mc = 68000;
    for (int t = 0; t < 6; ++t) {
        vhil_advance_ms(500U);
        board_firmware_tick(&rt, hal_millis());
    }
    /* Inject mechanical rotor stall */
    pl->fault_fan_stalled = true;
    for (int t = 0; t < 10; ++t) {
        vhil_advance_ms(500U);
        board_firmware_tick(&rt, hal_millis());
    }
    s4_pass = (rt.fan.state == FAN_STATE_FAULT_STALL) &&
              (rt.fan.fault == FAN_FAULT_STALL_LATCHED) &&
              (rt.fan.kick_retries == FAN_MAX_KICK_RETRIES) &&
              (rt.fan.measured_rpm == 0U) &&
              rt.fan.thermal_throttle;
#endif
    if (s4_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"fan_stall_fault_injection\\",\\n");
    printf("      \\"passed\\": %s,\\n", s4_pass ? "true" : "false");
    printf("      \\"fan_state\\": \\"%s\\", \\"fan_fault\\": \\"%s\\", \\"kick_retries\\": %u, \\"measured_rpm\\": %u, \\"thermal_throttle\\": %s\\n",
           thermal_fan_state_name(rt.fan.state),
           thermal_fan_fault_name(rt.fan.fault),
           (unsigned)rt.fan.kick_retries,
           rt.fan.measured_rpm,
           rt.fan.thermal_throttle ? "true" : "false");
    printf("    },\\n");

    /* ==================== Scenario 5: Brownout Fault Injection (V1V1_CORE) ==================== */
    vhil_reset(&init_plant);
    (void)board_run_post(&rt, vhil_advance_ms);
    pl = vhil_get_plant();
    pl->fault_pg_1v1_stuck_low = true;
    vhil_advance_ms(5U);
    board_firmware_tick(&rt, hal_millis());
#if BOARD_HAS_POWER_SEQ
    bool s5_pass = (rt.pwr.state == PWR_STATE_FAULT_BROWNOUT) &&
                   (rt.pwr.fault == PWR_FAULT_1V1_BROWNOUT) &&
                   (!rt.pwr.en_1v8_asserted) &&
                   (!rt.pwr.resets_released) &&
                   (!rt.pwr.led_act_on);
#else
    bool s5_pass = true;
#endif
    if (s5_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"brownout_fault_injection\\",\\n");
    printf("      \\"passed\\": %s,\\n", s5_pass ? "true" : "false");
    printf("      \\"state\\": \\"%s\\", \\"fault\\": \\"%s\\", \\"en_1v8\\": %s, \\"resets_released\\": %s\\n",
           power_seq_state_name(rt.pwr.state),
           power_seq_fault_name(rt.pwr.fault),
           rt.pwr.en_1v8_asserted ? "true" : "false",
           rt.pwr.resets_released ? "true" : "false");
    printf("    },\\n");

    /* ==================== Scenario 6: Power Button Short + Long-Press Shutdown ==================== */
    vhil_reset(&init_plant);
    (void)board_run_post(&rt, vhil_advance_ms);
    pl = vhil_get_plant();
    /* Short press (500 ms) must be ignored */
    pl->btn_pressed_active = true;
    for (int t = 0; t < 5; ++t) {
        vhil_advance_ms(100U);
        board_firmware_tick(&rt, hal_millis());
    }
    pl->btn_pressed_active = false;
    vhil_advance_ms(100U);
    board_firmware_tick(&rt, hal_millis());
    bool still_running_after_short = (rt.pwr.state == PWR_STATE_RUNNING);

    /* Long press (3200 ms) must cleanly shut down rails */
    pl->btn_pressed_active = true;
    for (int t = 0; t < 35; ++t) {
        vhil_advance_ms(100U);
        board_firmware_tick(&rt, hal_millis());
    }
    pl->btn_pressed_active = false;
    vhil_advance_ms(50U);
    board_firmware_tick(&rt, hal_millis());
#if BOARD_HAS_PWR_BTN
    bool s6_pass = still_running_after_short &&
                   (rt.pwr.short_press_count == 1U) &&
                   (rt.pwr.state == PWR_STATE_SHUTDOWN_DONE) &&
                   (!rt.pwr.en_1v8_asserted) &&
                   (!rt.pwr.resets_released) &&
                   (!rt.pwr.led_act_on);
#else
    bool s6_pass = true;
#endif
    if (s6_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"power_button_long_press_shutdown\\",\\n");
    printf("      \\"passed\\": %s,\\n", s6_pass ? "true" : "false");
    printf("      \\"still_running_after_short\\": %s, \\"short_press_count\\": %u, \\"final_state\\": \\"%s\\", \\"en_1v8\\": %s\\n",
           still_running_after_short ? "true" : "false",
           rt.pwr.short_press_count,
           power_seq_state_name(rt.pwr.state),
           rt.pwr.en_1v8_asserted ? "true" : "false");
    printf("    },\\n");

    /* ==================== Scenario 7: Startup 3V3 PG Timeout Fault Injection ==================== */
    vhil_reset(&init_plant);
    pl = vhil_get_plant();
    pl->fault_pg_3v3_stuck_low = true;
    bool post_timeout_ret = board_run_post(&rt, vhil_advance_ms);
#if BOARD_HAS_POWER_SEQ
    bool s7_pass = (!post_timeout_ret) &&
                   (rt.pwr.state == PWR_STATE_FAULT_TIMEOUT) &&
                   (rt.pwr.fault == PWR_FAULT_3V3_TIMEOUT) &&
                   (!rt.pwr.en_1v8_asserted);
#else
    bool s7_pass = post_timeout_ret;
#endif
    if (s7_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"startup_3v3_timeout_fault_injection\\",\\n");
    printf("      \\"passed\\": %s,\\n", s7_pass ? "true" : "false");
    printf("      \\"state\\": \\"%s\\", \\"fault\\": \\"%s\\", \\"en_1v8_never_asserted\\": %s\\n",
           power_seq_state_name(rt.pwr.state),
           power_seq_fault_name(rt.pwr.fault),
           (!rt.pwr.en_1v8_asserted) ? "true" : "false");
    printf("    },\\n");

    /* ==================== Scenario 8: Passive CNC Armor SKU (No Fan, No False Stall) ==================== */
    vhil_reset(&init_plant);
    (void)board_run_post(&rt, vhil_advance_ms);
    pl = vhil_get_plant();
    pl->fault_fan_stalled = true; /* Simulate SKU B: J_FAN unpopulated -> 0 RPM */
    thermal_fan_set_profile(&rt.fan, THERMAL_PROFILE_PASSIVE_ARMOR, hal_millis());
    bool s8_no_stall_60c = true;
    bool s8_soft_76c = true;
    bool s8_crit_86c = true;
#if BOARD_HAS_FAN
    pl->soc_temp_mc = 60000;
    for (int t = 0; t < 6; ++t) {
        vhil_advance_ms(500U);
        board_firmware_tick(&rt, hal_millis());
    }
    s8_no_stall_60c = (rt.fan.state == FAN_STATE_OFF) &&
                      (rt.fan.fault == FAN_FAULT_NONE) &&
                      (rt.fan.duty_permille == 0U) &&
                      (!rt.fan.soft_throttle) &&
                      (!rt.fan.overtemp_critical);

    pl->soc_temp_mc = 76000;
    for (int t = 0; t < 6; ++t) {
        vhil_advance_ms(500U);
        board_firmware_tick(&rt, hal_millis());
    }
    s8_soft_76c = (rt.fan.fault == FAN_FAULT_NONE) &&
                  (rt.fan.duty_permille == 0U) &&
                  rt.fan.soft_throttle &&
                  rt.fan.thermal_throttle &&
                  (!rt.fan.overtemp_critical);

    pl->soc_temp_mc = 86000;
    for (int t = 0; t < 6; ++t) {
        vhil_advance_ms(500U);
        board_firmware_tick(&rt, hal_millis());
    }
    s8_crit_86c = (rt.fan.fault == FAN_FAULT_NONE) &&
                  (rt.fan.duty_permille == 0U) &&
                  rt.fan.soft_throttle &&
                  rt.fan.overtemp_critical;
#endif
    bool s8_pass = s8_no_stall_60c && s8_soft_76c && s8_crit_86c;
    if (s8_pass) passed_count++;
    printf("    {\\n");
    printf("      \\"name\\": \\"passive_armor_no_fan_no_false_stall\\",\\n");
    printf("      \\"passed\\": %s,\\n", s8_pass ? "true" : "false");
    printf("      \\"profile\\": \\"%s\\", \\"fan_fault\\": \\"%s\\", \\"no_stall_at_60c\\": %s, \\"soft_throttle_at_76c\\": %s, \\"critical_at_86c\\": %s\\n",
           thermal_fan_profile_name(rt.fan.profile),
           thermal_fan_fault_name(rt.fan.fault),
           s8_no_stall_60c ? "true" : "false",
           s8_soft_76c ? "true" : "false",
           s8_crit_86c ? "true" : "false");
    printf("    }\\n");

    printf("  ],\\n");
    printf("  \\"passed_scenarios\\": %d,\\n", passed_count);
    printf("  \\"total_scenarios\\": %d,\\n", total_scenarios);
    printf("  \\"all_passed\\": %s\\n", (passed_count == total_scenarios) ? "true" : "false");
    printf("}\\n");

    return (passed_count == total_scenarios) ? 0 : 1;
}
"""

CMAKE_LISTS_TXT = """cmake_minimum_required(VERSION 3.20)
project(aifw_{board_c_name} LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(board_firmware_obj OBJECT
    src/power_seq.c
    src/thermal_fan.c
    src/peripherals.c
    src/main.c
)
target_include_directories(board_firmware_obj PUBLIC include)
target_compile_options(board_firmware_obj PRIVATE -ffreestanding -Wall -Wextra -Werror -O2)

add_executable(vhil_testbench
    $<TARGET_OBJECTS:board_firmware_obj>
    vhil/vhil_hal.c
    vhil/vhil_runner.c
)
target_include_directories(vhil_testbench PRIVATE include vhil)
target_compile_options(vhil_testbench PRIVATE -Wall -Wextra -Werror -O2)
"""


def generate_firmware(
    contract_or_path: dict[str, Any] | str | Path,
    output_dir: str | Path,
) -> dict[str, Any]:
    """Generate contract-locked firmware, DTS, and VHIL harness into `output_dir`."""
    if isinstance(contract_or_path, (str, Path)):
        cpath = Path(contract_or_path).resolve()
        contract = json.loads(cpath.read_text(encoding="utf-8"))
    else:
        contract = contract_or_path

    if contract.get("schema") != CONTRACT_SCHEMA:
        raise ValueError(f"Unsupported contract schema: {contract.get('schema')}")

    hash_ok, recorded, expected = verify_contract_hash(contract)
    if not hash_ok:
        raise ValueError(
            f"Refusing codegen: hardware_contract.json SHA256 lock mismatch "
            f"(recorded={recorded}, computed={expected})"
        )

    static_checks = contract.get("static_checks", {})
    if not static_checks.get("ok", False):
        errs = static_checks.get("errors", [])
        raise ValueError(
            f"Refusing codegen: hardware contract has {len(errs)} blocking DRC error(s): "
            + "; ".join(e.get("message", str(e)) for e in errs[:5])
        )

    out_root = Path(output_dir).resolve()
    board_name = contract["board_name"]
    dts_filename = f"{_slug(board_name)}.dts"
    board_c_name = sanitize_c_ident(board_name).lower()

    files: dict[str, str] = {
        "include/board_contract.h": render_board_contract_h(contract),
        "include/board_hal.h": BOARD_HAL_H,
        "include/power_seq.h": POWER_SEQ_H,
        "include/thermal_fan.h": THERMAL_FAN_H,
        "include/peripherals.h": PERIPHERALS_H,
        "include/board_firmware.h": BOARD_FIRMWARE_H,
        "src/power_seq.c": POWER_SEQ_C,
        "src/thermal_fan.c": THERMAL_FAN_C,
        "src/peripherals.c": PERIPHERALS_C,
        "src/main.c": MAIN_C,
        f"dts/{dts_filename}": render_dts(contract),
        "vhil/vhil_hal.h": VHIL_HAL_H,
        "vhil/vhil_hal.c": VHIL_HAL_C,
        "vhil/vhil_runner.c": VHIL_RUNNER_C,
        "CMakeLists.txt": CMAKE_LISTS_TXT.format(board_c_name=board_c_name),
    }

    is_cm = is_cortex_m_contract(contract)
    if is_cm:
        files.update(
            {
                "arch/startup_cortex_m.S": render_startup_cortex_m_s(contract),
                "arch/linker.ld": render_linker_ld(contract),
                "include/factory_test.h": FACTORY_TEST_H,
                "src/factory_test.c": FACTORY_TEST_C,
                "include/mcu_bsp.h": MCU_BSP_H,
                "src/mcu_bsp.c": render_mcu_bsp_c(contract),
                "zephyr/board.overlay": render_zephyr_overlay(contract),
                "flash/flash_openocd.cfg": render_openocd_cfg(contract),
            }
        )

    written: list[dict[str, Any]] = []
    for rel, content in files.items():
        fpath = out_root / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        # Ensure writable if overwriting a previously generated read-only file
        if fpath.exists():
            try:
                fpath.chmod(0o644)
            except OSError:
                pass
        data = content.encode("utf-8")
        fpath.write_bytes(data)
        written.append(
            {
                "path": rel,
                "bytes": len(data),
                "sha256": sha256_bytes(data),
            }
        )

    manifest = {
        "schema": "FirmwareManifest/1",
        "board_name": board_name,
        "contract_sha256": contract["contract_sha256"],
        "output_dir": str(out_root),
        "board_contract_header": "include/board_contract.h",
        "dts_file": f"dts/{dts_filename}",
        "core_sources": [
            "src/power_seq.c",
            "src/thermal_fan.c",
            "src/peripherals.c",
            "src/main.c",
        ],
        "vhil_sources": [
            "vhil/vhil_hal.c",
            "vhil/vhil_runner.c",
        ],
        "files": written,
    }
    if is_cm:
        cm_spec = cortex_m_target_spec(contract)
        manifest["cortex_m_baremetal"] = {
            "family": cm_spec["family"],
            "cpu": cm_spec["cpu"],
            "flash_origin": f"0x{cm_spec['flash_origin']:08X}",
            "flash_bytes": cm_spec["flash_bytes"],
            "ram_origin": f"0x{cm_spec['ram_origin']:08X}",
            "ram_bytes": cm_spec["ram_bytes"],
            "startup": "arch/startup_cortex_m.S",
            "linker_script": "arch/linker.ld",
            "bsp_sources": ["src/mcu_bsp.c", "src/factory_test.c"],
            "zephyr_overlay": "zephyr/board.overlay",
            "openocd_cfg": "flash/flash_openocd.cfg",
        }
    manifest_path = out_root / "firmware_manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest
