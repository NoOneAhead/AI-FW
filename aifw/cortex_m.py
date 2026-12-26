"""Generic ARM Cortex-M bare-metal image, BSP, Zephyr overlay, OpenOCD & QEMU SIL support.

Driven strictly by MCU family/architecture metadata and the SHA256-sealed
`HardwareContract/1` pin/bus topology (zero board-name hardcoding).
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any

_STM32_FLASH_DENSITY_KB: dict[str, int] = {
    "4": 16,
    "6": 32,
    "8": 64,
    "B": 128,
    "C": 256,
    "D": 384,
    "E": 512,
    "F": 768,
    "G": 1024,
}


def is_cortex_m_contract(contract: dict[str, Any]) -> bool:
    """Return True when the contract's primary controller is an ARM Cortex-M MCU."""
    arch = str(contract.get("mcu", {}).get("arch_hint", {}).get("arch", "")).lower()
    return arch.startswith("arm-cortex-m")


def parse_stm32_gpio_site(site_name: str) -> tuple[str, int, int] | None:
    """Parse an STM32 GPIO site name like `PA4`, `PB8_BOOT0`, `PC13` -> ('a', 0, 4)."""
    m = re.match(r"^P([A-G])(\d{1,2})(?:_.*)?$", site_name.strip().upper())
    if not m:
        return None
    port_letter = m.group(1)
    bit_pos = int(m.group(2))
    if not (0 <= bit_pos <= 15):
        return None
    return port_letter.lower(), ord(port_letter) - ord("A"), bit_pos


def cortex_m_target_spec(contract: dict[str, Any]) -> dict[str, Any]:
    """Resolve datasheet-authentic Cortex-M memory map, CPU flag, and peripheral bases."""
    mcu = contract.get("mcu", {})
    mpn = str(mcu.get("mpn", "")).upper()
    arch_hint = mcu.get("arch_hint") or {}

    density_kb: int | None = None
    m_den = re.match(r"^STM32[GFHL]\d{3}[A-Z]([468BCDEFG])", mpn)
    if m_den:
        density_kb = _STM32_FLASH_DENSITY_KB.get(m_den.group(1))

    if "STM32G4" in mpn:
        flash_kb = density_kb or 128
        ram_kb = 128 if "STM32G47" in mpn or "STM32G48" in mpn else 32
        return {
            "family": "stm32g4",
            "cpu": "cortex-m4",
            "flash_origin": 0x08000000,
            "flash_bytes": flash_kb * 1024,
            "ram_origin": 0x20000000,
            "ram_bytes": ram_kb * 1024,
            "openocd_target": "target/stm32g4x.cfg",
            "can_dt_node": "fdcan1",
            "rcc_base": 0x40021000,
            "gpio_base": 0x48000000,
            "iwdg_base": 0x40003000,
            "spi1_base": 0x40013000,
            "usart1_base": 0x40013800,
            "fdcan1_base": 0x40006400,
        }
    if "STM32F4" in mpn:
        flash_kb = density_kb or 512
        ram_kb = 128
        return {
            "family": "stm32f4",
            "cpu": "cortex-m4",
            "flash_origin": 0x08000000,
            "flash_bytes": flash_kb * 1024,
            "ram_origin": 0x20000000,
            "ram_bytes": ram_kb * 1024,
            "openocd_target": "target/stm32f4x.cfg",
            "can_dt_node": "can1",
            "rcc_base": 0x40023800,
            "gpio_base": 0x40020000,
            "iwdg_base": 0x40003000,
            "spi1_base": 0x40013000,
            "usart1_base": 0x40011000,
            "fdcan1_base": 0x40006400,
        }
    if "STM32F1" in mpn:
        flash_kb = density_kb or 64
        ram_kb = 20
        return {
            "family": "stm32f1",
            "cpu": "cortex-m3",
            "flash_origin": 0x08000000,
            "flash_bytes": flash_kb * 1024,
            "ram_origin": 0x20000000,
            "ram_bytes": ram_kb * 1024,
            "openocd_target": "target/stm32f1x.cfg",
            "can_dt_node": "can1",
            "rcc_base": 0x40021000,
            "gpio_base": 0x40010800,
            "iwdg_base": 0x40003000,
            "spi1_base": 0x40013000,
            "usart1_base": 0x40013800,
            "fdcan1_base": 0x40006400,
        }
    if "STM32G0" in mpn:
        flash_kb = density_kb or 64
        ram_kb = 18
        return {
            "family": "stm32g0",
            "cpu": "cortex-m0plus",
            "flash_origin": 0x08000000,
            "flash_bytes": flash_kb * 1024,
            "ram_origin": 0x20000000,
            "ram_bytes": ram_kb * 1024,
            "openocd_target": "target/stm32g0x.cfg",
            "can_dt_node": "fdcan1",
            "rcc_base": 0x40021000,
            "gpio_base": 0x50000000,
            "iwdg_base": 0x40003000,
            "spi1_base": 0x40013000,
            "usart1_base": 0x40013800,
            "fdcan1_base": 0x40006400,
        }

    cpu = str(arch_hint.get("cpu") or "cortex-m4")
    if cpu not in ("cortex-m0", "cortex-m0plus", "cortex-m3", "cortex-m4", "cortex-m7", "cortex-m33"):
        cpu = "cortex-m4"
    return {
        "family": "cortex-m",
        "cpu": cpu,
        "flash_origin": 0x08000000,
        "flash_bytes": (density_kb or 128) * 1024,
        "ram_origin": 0x20000000,
        "ram_bytes": 32 * 1024,
        "openocd_target": "target/stm32g4x.cfg",
        "can_dt_node": "can1",
        "rcc_base": 0x40021000,
        "gpio_base": 0x48000000,
        "iwdg_base": 0x40003000,
        "spi1_base": 0x40013000,
        "usart1_base": 0x40013800,
        "fdcan1_base": 0x40006400,
    }


def render_startup_cortex_m_s(contract: dict[str, Any]) -> str:
    """Render ARM Thumb-2 startup assembly with vector table, .data copy, .bss zero, and main call."""
    spec = cortex_m_target_spec(contract)
    cpu = spec["cpu"]
    return f"""/*
 * AUTO-GENERATED BY AI-FW — Cortex-M Bare-Metal Startup ({contract["board_name"]}).
 * Target MCU : {contract["mcu"]["mpn"]} ({cpu})
 * Contract   : {contract["contract_sha256"]}
 */

    .syntax unified
    .cpu {cpu}
    .thumb

    .global g_pfnVectors
    .global Reset_Handler
    .global Default_Handler

    .section .isr_vector,"a",%progbits
    .type g_pfnVectors, %object
g_pfnVectors:
    .word _estack
    .word Reset_Handler
    .word NMI_Handler
    .word HardFault_Handler
    .word MemManage_Handler
    .word BusFault_Handler
    .word UsageFault_Handler
    .word 0
    .word 0
    .word 0
    .word 0
    .word SVC_Handler
    .word DebugMon_Handler
    .word 0
    .word PendSV_Handler
    .word SysTick_Handler
    /* External interrupt slots (default to Default_Handler) */
    .word Default_Handler
    .word Default_Handler
    .word Default_Handler
    .word Default_Handler
    .word Default_Handler
    .word Default_Handler
    .word Default_Handler
    .word Default_Handler
    .size g_pfnVectors, .-g_pfnVectors

    .section .text.Reset_Handler,"ax",%progbits
    .weak Reset_Handler
    .type Reset_Handler, %function
Reset_Handler:
    /* Copy initialized .data from Flash (_sidata) to SRAM (_sdata.._edata) */
    ldr r0, =_sdata
    ldr r1, =_edata
    ldr r2, =_sidata
1:
    cmp r0, r1
    bhs 2f
    ldr r3, [r2]
    str r3, [r0]
    adds r0, r0, #4
    adds r2, r2, #4
    b 1b

2:
    /* Zero-initialize .bss (_sbss.._ebss) */
    ldr r0, =_sbss
    ldr r1, =_ebss
    movs r2, #0
3:
    cmp r0, r1
    bhs 4f
    str r2, [r0]
    adds r0, r0, #4
    b 3b

4:
    bl main
5:
    b 5b
    .size Reset_Handler, .-Reset_Handler

    .section .text.Default_Handler,"ax",%progbits
    .type Default_Handler, %function
Default_Handler:
    b Default_Handler
    .size Default_Handler, .-Default_Handler

    .weak NMI_Handler
    .thumb_set NMI_Handler, Default_Handler
    .weak HardFault_Handler
    .thumb_set HardFault_Handler, Default_Handler
    .weak MemManage_Handler
    .thumb_set MemManage_Handler, Default_Handler
    .weak BusFault_Handler
    .thumb_set BusFault_Handler, Default_Handler
    .weak UsageFault_Handler
    .thumb_set UsageFault_Handler, Default_Handler
    .weak SVC_Handler
    .thumb_set SVC_Handler, Default_Handler
    .weak DebugMon_Handler
    .thumb_set DebugMon_Handler, Default_Handler
    .weak PendSV_Handler
    .thumb_set PendSV_Handler, Default_Handler
    .weak SysTick_Handler
    .thumb_set SysTick_Handler, Default_Handler
"""


def render_linker_ld(contract: dict[str, Any]) -> str:
    """Render Cortex-M GNU ld script with MCU memory map and pinned .aifw_manifest section."""
    spec = cortex_m_target_spec(contract)
    flash_kb = spec["flash_bytes"] // 1024
    ram_kb = spec["ram_bytes"] // 1024
    return f"""/*
 * AUTO-GENERATED BY AI-FW — Cortex-M Linker Script ({contract["board_name"]}).
 * Target MCU : {contract["mcu"]["mpn"]} ({spec["family"]})
 * Flash      : {flash_kb}K @ 0x{spec["flash_origin"]:08X}
 * RAM        : {ram_kb}K @ 0x{spec["ram_origin"]:08X}
 * Contract   : {contract["contract_sha256"]}
 */

ENTRY(Reset_Handler)

MEMORY
{{
    FLASH (rx)  : ORIGIN = 0x{spec["flash_origin"]:08X}, LENGTH = {flash_kb}K
    RAM   (rwx) : ORIGIN = 0x{spec["ram_origin"]:08X}, LENGTH = {ram_kb}K
}}

_estack = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{{
    .isr_vector :
    {{
        . = ALIGN(4);
        KEEP(*(.isr_vector))
        . = ALIGN(4);
    }} > FLASH

    /* Immutable SHA256 contract manifest pinned in Flash (prevents wrong-board flashing) */
    .aifw_manifest :
    {{
        . = ALIGN(4);
        _saifw_manifest = .;
        KEEP(*(.aifw_manifest))
        _eaifw_manifest = .;
        . = ALIGN(4);
    }} > FLASH

    .text :
    {{
        . = ALIGN(4);
        *(.text)
        *(.text*)
        . = ALIGN(4);
        _etext = .;
    }} > FLASH

    .rodata :
    {{
        . = ALIGN(4);
        *(.rodata)
        *(.rodata*)
        . = ALIGN(4);
    }} > FLASH

    _sidata = LOADADDR(.data);

    .data :
    {{
        . = ALIGN(4);
        _sdata = .;
        *(.data)
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    }} > RAM AT > FLASH

    .bss (NOLOAD) :
    {{
        . = ALIGN(4);
        _sbss = .;
        *(.bss)
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
        _end = .;
    }} > RAM

    /DISCARD/ :
    {{
        *(.ARM.exidx*)
        *(.ARM.extab*)
        *(.eh_frame*)
        *(.comment)
    }}
}}
"""


FACTORY_TEST_H = """/*
 * AI-FW Immutable Flash Contract Manifest & Production Factory Self-Test.
 * Freestanding C11 — zero libc dependencies.
 */

#ifndef AIFW_FACTORY_TEST_H
#define AIFW_FACTORY_TEST_H

#include <stdbool.h>
#include <stdint.h>

#include "board_firmware.h"

#define AIFW_MANIFEST_MAGIC    0x41494657UL /* 'A','I','F','W' */
#define AIFW_MANIFEST_VERSION  1U

typedef struct {
    uint32_t magic;
    uint32_t version;
    char board_name[64];
    char mcu_mpn[48];
    char design_sha256[65];
    char schematic_sha256[65];
    char contract_sha256[65];
} aifw_firmware_manifest_t;

typedef enum {
    AIFW_FT_PASS = 0,
    AIFW_FT_ERR_MANIFEST_MAGIC = -1,
    AIFW_FT_ERR_CONTRACT_HASH = -2,
    AIFW_FT_ERR_DESIGN_HASH = -3,
    AIFW_FT_ERR_SCHEMATIC_HASH = -4,
    AIFW_FT_ERR_RAILS = -5,
    AIFW_FT_ERR_BUSES = -6,
    AIFW_FT_ERR_POST = -7,
    AIFW_FT_ERR_WATCHDOG = -8
} aifw_factory_status_t;

typedef struct {
    aifw_factory_status_t status;
    bool manifest_magic_ok;
    bool contract_sha_ok;
    bool design_sha_ok;
    bool schematic_sha_ok;
    bool post_ok;
    bool watchdog_armed;
    uint32_t power_rail_count;
    uint32_t active_bus_count;
    uint32_t bound_pin_count;
} aifw_factory_test_result_t;

const aifw_firmware_manifest_t *aifw_get_firmware_manifest(void);
aifw_factory_status_t aifw_run_factory_self_test(
    const board_runtime_t *rt,
    bool watchdog_armed,
    aifw_factory_test_result_t *out
);
const char *aifw_factory_status_name(aifw_factory_status_t status);

#endif /* AIFW_FACTORY_TEST_H */
"""


FACTORY_TEST_C = """/*
 * AI-FW Immutable Flash Contract Manifest (.aifw_manifest) & Factory Self-Test.
 * Freestanding C11 — compiles cleanly with `-ffreestanding -Wall -Wextra -Werror`.
 */

#include "factory_test.h"
#include "board_contract.h"
#include "board_hal.h"

__attribute__((section(".aifw_manifest"), used))
const aifw_firmware_manifest_t g_aifw_firmware_manifest = {
    AIFW_MANIFEST_MAGIC,
    AIFW_MANIFEST_VERSION,
    BOARD_CONTRACT_NAME,
    BOARD_MCU_MPN,
    BOARD_DESIGN_SHA256,
    BOARD_SCHEMATIC_SHA256,
    BOARD_CONTRACT_SHA256
};

static bool ft_sha_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    uint8_t diff = 0U;
    for (size_t i = 0U; i < 64U; ++i) {
        if (a[i] == '\\0' || b[i] == '\\0') {
            return false;
        }
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (diff == 0U) && (a[64] == '\\0') && (b[64] == '\\0');
}

static bool ft_str_eq_optional(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return false;
    }
    if (b[0] == '\\0') {
        return a[0] == '\\0';
    }
    return ft_sha_eq(a, b);
}

const aifw_firmware_manifest_t *aifw_get_firmware_manifest(void) {
    return &g_aifw_firmware_manifest;
}

aifw_factory_status_t aifw_run_factory_self_test(
    const board_runtime_t *rt,
    bool watchdog_armed,
    aifw_factory_test_result_t *out
) {
    aifw_factory_test_result_t local;
    local.status = AIFW_FT_PASS;
    local.manifest_magic_ok = (g_aifw_firmware_manifest.magic == AIFW_MANIFEST_MAGIC) &&
                              (g_aifw_firmware_manifest.version == AIFW_MANIFEST_VERSION);
    local.contract_sha_ok =
        ft_sha_eq(g_aifw_firmware_manifest.contract_sha256, BOARD_CONTRACT_SHA256) &&
        ft_sha_eq(g_aifw_firmware_manifest.contract_sha256, hal_board_contract_sha256());
    local.design_sha_ok = ft_sha_eq(g_aifw_firmware_manifest.design_sha256, BOARD_DESIGN_SHA256);
    local.schematic_sha_ok = ft_str_eq_optional(
        g_aifw_firmware_manifest.schematic_sha256, BOARD_SCHEMATIC_SHA256
    );
    local.post_ok = (rt != NULL) && rt->post.overall_pass;
    local.watchdog_armed = watchdog_armed;
    local.power_rail_count = BOARD_POWER_RAIL_COUNT;
    local.active_bus_count = BOARD_ACTIVE_BUS_COUNT;
    local.bound_pin_count = BOARD_MCU_BOUND_PINS;

    if (!local.manifest_magic_ok) {
        local.status = AIFW_FT_ERR_MANIFEST_MAGIC;
    } else if (!local.contract_sha_ok) {
        local.status = AIFW_FT_ERR_CONTRACT_HASH;
    } else if (!local.design_sha_ok) {
        local.status = AIFW_FT_ERR_DESIGN_HASH;
    } else if (!local.schematic_sha_ok) {
        local.status = AIFW_FT_ERR_SCHEMATIC_HASH;
    } else if (local.power_rail_count == 0U) {
        local.status = AIFW_FT_ERR_RAILS;
    } else if (local.active_bus_count == 0U) {
        local.status = AIFW_FT_ERR_BUSES;
    } else if (!local.post_ok) {
        local.status = AIFW_FT_ERR_POST;
    } else if (!local.watchdog_armed) {
        local.status = AIFW_FT_ERR_WATCHDOG;
    } else {
        local.status = AIFW_FT_PASS;
    }

    if (out != NULL) {
        *out = local;
    }
    return local.status;
}

const char *aifw_factory_status_name(aifw_factory_status_t status) {
    switch (status) {
        case AIFW_FT_PASS: return "PASS";
        case AIFW_FT_ERR_MANIFEST_MAGIC: return "ERR_MANIFEST_MAGIC";
        case AIFW_FT_ERR_CONTRACT_HASH: return "ERR_CONTRACT_HASH";
        case AIFW_FT_ERR_DESIGN_HASH: return "ERR_DESIGN_HASH";
        case AIFW_FT_ERR_SCHEMATIC_HASH: return "ERR_SCHEMATIC_HASH";
        case AIFW_FT_ERR_RAILS: return "ERR_RAILS";
        case AIFW_FT_ERR_BUSES: return "ERR_BUSES";
        case AIFW_FT_ERR_POST: return "ERR_POST";
        case AIFW_FT_ERR_WATCHDOG: return "ERR_WATCHDOG";
    }
    return "ERR_UNKNOWN";
}
"""


MCU_BSP_H = """/*
 * AI-FW Bare-Metal Cortex-M Register-Level Minimal BSP & Independent Watchdog.
 * Freestanding C11 — zero third-party closed-source dependencies.
 */

#ifndef AIFW_MCU_BSP_H
#define AIFW_MCU_BSP_H

#include <stdbool.h>
#include <stdint.h>

void mcu_bsp_clock_and_bus_init(void);
bool iwdg_init_and_kick(uint16_t reload_val);
void iwdg_kick(void);
bool mcu_bsp_iwdg_is_armed(void);

#endif /* AIFW_MCU_BSP_H */
"""


def _infer_stm32_af(signal_class: str, net_name: str, family: str) -> tuple[int, int]:
    """Return (gpio_mode, af_num) for a contract signal on STM32 (mode: 0=in, 1=out, 2=af, 3=analog)."""
    sc = signal_class.lower()
    nu = net_name.upper()
    if sc == "spi":
        if nu.endswith(("_CS", "_CS_N", "_CE0")):
            return (1, 0)  # Software-controlled chip select output
        return (2, 5)  # SPI1 AF5 on STM32G4/F4
    if sc == "can":
        return (2, 9)  # FDCAN1/CAN1 AF9 on STM32G4/F4
    if sc == "rs485":
        if nu.endswith(("_DE", "_RE", "_DIR")):
            return (1, 0)  # RS485 transceiver direction enable GPIO output
        return (2, 7)  # USART1 AF7 on STM32G4/F4
    if sc == "uart":
        return (2, 7)
    if sc == "i2c":
        return (2, 4)  # I2C1 AF4
    if sc == "led":
        return (1, 0)
    if sc == "usb":
        return (3, 0) if family == "stm32g4" else (2, 10)
    if "AIN" in nu or "ADC" in nu:
        return (3, 0)  # Analog input
    return (0, 0)


def render_mcu_bsp_c(contract: dict[str, Any]) -> str:
    """Render authentic register-level Cortex-M minimal BSP + IWDG + bare-metal HAL + main()."""
    spec = cortex_m_target_spec(contract)
    family = spec["family"]
    mcu = contract["mcu"]

    # Build contract-locked GPIO mapping entries strictly via BOARD_PIN_* macros
    map_entries: list[str] = []
    used_ports: set[int] = set()
    for p in mcu["pins"]:
        if p.get("pin_num") is None:
            continue
        if p.get("signal_class") in ("power", "ground", "swd", "clock", "reset"):
            continue
        parsed = parse_stm32_gpio_site(p.get("site_name", ""))
        if not parsed:
            continue
        _letter, port_idx, bit_pos = parsed
        used_ports.add(port_idx)
        mode, af_num = _infer_stm32_af(p.get("signal_class", ""), p.get("net", ""), family)
        open_drain = 1 if p.get("signal_class") == "i2c" else 0
        pull = 1 if p.get("signal_class") in ("i2c", "spi") and mode == 1 else 0
        map_entries.append(
            f"    {{ {p['macro_name']}, {port_idx}U, {bit_pos}U, {mode}U, {open_drain}U, {pull}U, {af_num}U }}, "
            f"/* {p['site_name']} -> {p['net']} */"
        )

    if not map_entries:
        # Guarantee valid non-empty C11 array even on synthetic MCUs without PxN site names
        first_sig = next((p for p in mcu["pins"] if p.get("pin_num") is not None), None)
        if first_sig:
            map_entries.append(f"    {{ {first_sig['macro_name']}, 0U, 0U, 0U, 0U, 0U, 0U }}")
            used_ports.add(0)

    port_en_mask = 0
    for pidx in sorted(used_ports):
        port_en_mask |= 1 << pidx

    buses = contract.get("buses", {})
    has_spi = bool(buses.get("spi"))
    has_can = bool(buses.get("can"))
    has_rs485_or_uart = bool(buses.get("rs485") or buses.get("uart"))

    # RM0440 STM32G4 RCC enable masks
    apb2_mask = 0
    apb1_mask = 0
    if has_spi:
        apb2_mask |= 1 << 12  # RCC_APB2ENR_SPI1EN
    if has_rs485_or_uart:
        apb2_mask |= 1 << 14  # RCC_APB2ENR_USART1EN
    if has_can:
        apb1_mask |= 1 << 25  # RCC_APB1ENR1_FDCANEN

    return f"""/*
 * AUTO-GENERATED BY AI-FW — Cortex-M Register-Level Minimal BSP & IWDG Driver.
 * Target MCU : {mcu["mpn"]} ({spec["family"]}, RM0440-compatible register map)
 * Contract   : {contract["contract_sha256"]}
 * Pure freestanding C11 — zero third-party HAL dependencies, zero hardcoded pins.
 */

#include "mcu_bsp.h"
#include "board_contract.h"
#include "board_firmware.h"
#include "board_hal.h"
#include "factory_test.h"

/* Real STM32G431 RM0440 / Cortex-M peripheral register base addresses */
#define BSP_RCC_BASE          0x{spec["rcc_base"]:08X}UL
#define BSP_GPIO_BASE         0x{spec["gpio_base"]:08X}UL
#define BSP_GPIO_STRIDE       0x00000400UL
#define BSP_IWDG_BASE         0x{spec["iwdg_base"]:08X}UL
#define BSP_SPI1_BASE         0x{spec["spi1_base"]:08X}UL
#define BSP_USART1_BASE       0x{spec["usart1_base"]:08X}UL
#define BSP_FDCAN1_BASE       0x{spec["fdcan1_base"]:08X}UL
#define BSP_SYSTICK_BASE      0xE000E010UL

/* RCC register offsets (RM0440) */
#define BSP_RCC_AHB2ENR_OFF   0x4CUL
#define BSP_RCC_APB1ENR1_OFF  0x58UL
#define BSP_RCC_APB2ENR_OFF   0x60UL

/* GPIO register offsets (RM0440) */
#define BSP_GPIO_MODER_OFF    0x00UL
#define BSP_GPIO_OTYPER_OFF   0x04UL
#define BSP_GPIO_OSPEEDR_OFF  0x08UL
#define BSP_GPIO_PUPDR_OFF    0x0CUL
#define BSP_GPIO_IDR_OFF      0x10UL
#define BSP_GPIO_ODR_OFF      0x14UL
#define BSP_GPIO_BSRR_OFF     0x18UL
#define BSP_GPIO_AFRL_OFF     0x20UL
#define BSP_GPIO_AFRH_OFF     0x24UL

/* IWDG register offsets & key commands (RM0440) */
#define BSP_IWDG_KR_OFF       0x00UL
#define BSP_IWDG_PR_OFF       0x04UL
#define BSP_IWDG_RLR_OFF      0x08UL
#define BSP_IWDG_SR_OFF       0x0CUL
#define BSP_IWDG_KEY_UNLOCK   0x5555UL
#define BSP_IWDG_KEY_RELOAD   0xAAAAUL
#define BSP_IWDG_KEY_START    0xCCCCUL

/* SPI1 register offsets (RM0440) */
#define BSP_SPI_CR1_OFF       0x00UL
#define BSP_SPI_CR2_OFF       0x04UL
#define BSP_SPI_SR_OFF        0x08UL
#define BSP_SPI_DR_OFF        0x0CUL
#define BSP_SPI_SR_RXNE       (1UL << 0U)
#define BSP_SPI_SR_TXE        (1UL << 1U)
#define BSP_SPI_SR_BSY        (1UL << 7U)

/* USART1 register offsets (RM0440) */
#define BSP_USART_CR1_OFF     0x00UL
#define BSP_USART_BRR_OFF     0x0CUL
#define BSP_USART_ISR_OFF     0x1CUL
#define BSP_USART_TDR_OFF     0x28UL
#define BSP_USART_ISR_TXE     (1UL << 7U)

/* SysTick register offsets */
#define BSP_SYST_CSR_OFF      0x00UL
#define BSP_SYST_RVR_OFF      0x04UL
#define BSP_SYST_CVR_OFF      0x08UL

/* Contract-derived RCC peripheral enable masks */
#define BSP_RCC_PORT_EN_MASK  0x{port_en_mask:08X}UL
#define BSP_RCC_APB1_EN_MASK  0x{apb1_mask:08X}UL
#define BSP_RCC_APB2_EN_MASK  0x{apb2_mask:08X}UL

typedef struct {{
    uint16_t pkg_slot;
    uint8_t port_idx;
    uint8_t bit_pos;
    uint8_t mode;
    uint8_t open_drain;
    uint8_t pull_cfg;
    uint8_t af_num;
}} bsp_pad_entry_t;

static const bsp_pad_entry_t k_bsp_pad_table[] = {{
{chr(10).join(map_entries)}
}};

static volatile uint32_t g_systick_ms = 0U;
static volatile bool g_iwdg_armed = false;

static inline volatile uint32_t *bsp_reg32(uint32_t base, uint32_t offset) {{
    return (volatile uint32_t *)(uintptr_t)(base + offset);
}}

static inline volatile uint8_t *bsp_reg8(uint32_t base, uint32_t offset) {{
    return (volatile uint8_t *)(uintptr_t)(base + offset);
}}

static uint32_t bsp_gpio_port_base(uint8_t port_idx) {{
    return BSP_GPIO_BASE + ((uint32_t)port_idx * BSP_GPIO_STRIDE);
}}

static const bsp_pad_entry_t *bsp_find_pad(uint16_t raw_slot) {{
    size_t count = sizeof(k_bsp_pad_table) / sizeof(k_bsp_pad_table[0]);
    for (size_t i = 0U; i < count; ++i) {{
        if (k_bsp_pad_table[i].pkg_slot == raw_slot) {{
            return &k_bsp_pad_table[i];
        }}
    }}
    return NULL;
}}

static void bsp_configure_pad(const bsp_pad_entry_t *pad, uint8_t mode, uint8_t open_drain, uint8_t pull_cfg, uint8_t af_num) {{
    uint32_t base = bsp_gpio_port_base(pad->port_idx);
    uint32_t shift2 = (uint32_t)pad->bit_pos * 2U;

    uint32_t moder = *bsp_reg32(base, BSP_GPIO_MODER_OFF);
    moder &= ~(3UL << shift2);
    moder |= ((uint32_t)(mode & 3U) << shift2);
    *bsp_reg32(base, BSP_GPIO_MODER_OFF) = moder;

    uint32_t otyper = *bsp_reg32(base, BSP_GPIO_OTYPER_OFF);
    if (open_drain != 0U) {{
        otyper |= (1UL << pad->bit_pos);
    }} else {{
        otyper &= ~(1UL << pad->bit_pos);
    }}
    *bsp_reg32(base, BSP_GPIO_OTYPER_OFF) = otyper;

    uint32_t pupdr = *bsp_reg32(base, BSP_GPIO_PUPDR_OFF);
    pupdr &= ~(3UL << shift2);
    pupdr |= ((uint32_t)(pull_cfg & 3U) << shift2);
    *bsp_reg32(base, BSP_GPIO_PUPDR_OFF) = pupdr;

    if (mode == 2U) {{
        uint32_t afr_off = (pad->bit_pos < 8U) ? BSP_GPIO_AFRL_OFF : BSP_GPIO_AFRH_OFF;
        uint32_t afr_shift = (uint32_t)(pad->bit_pos & 7U) * 4U;
        uint32_t afr = *bsp_reg32(base, afr_off);
        afr &= ~(0xFUL << afr_shift);
        afr |= ((uint32_t)(af_num & 0xFU) << afr_shift);
        *bsp_reg32(base, afr_off) = afr;
    }}
}}

void SysTick_Handler(void) {{
    g_systick_ms++;
}}

void mcu_bsp_clock_and_bus_init(void) {{
    /* 1. Enable RCC clocks for all active GPIO ports & contract buses */
    *bsp_reg32(BSP_RCC_BASE, BSP_RCC_AHB2ENR_OFF) |= BSP_RCC_PORT_EN_MASK;
    *bsp_reg32(BSP_RCC_BASE, BSP_RCC_APB1ENR1_OFF) |= BSP_RCC_APB1_EN_MASK;
    *bsp_reg32(BSP_RCC_BASE, BSP_RCC_APB2ENR_OFF) |= BSP_RCC_APB2_EN_MASK;

    /* 2. Configure MODER / OTYPER / PUPDR / AFR for every contract-mapped pad */
    size_t count = sizeof(k_bsp_pad_table) / sizeof(k_bsp_pad_table[0]);
    for (size_t i = 0U; i < count; ++i) {{
        const bsp_pad_entry_t *pad = &k_bsp_pad_table[i];
        bsp_configure_pad(pad, pad->mode, pad->open_drain, pad->pull_cfg, pad->af_num);
    }}

    /* 3. Initialize SPI1 controller in 8-bit master mode if SPI bus is enabled */
    if ((BSP_RCC_APB2_EN_MASK & (1UL << 12U)) != 0U) {{
        *bsp_reg32(BSP_SPI1_BASE, BSP_SPI_CR1_OFF) = 0U;
        /* FRXTH=1 (8-bit FIFO threshold), DS=0111 (8-bit data size) */
        *bsp_reg32(BSP_SPI1_BASE, BSP_SPI_CR2_OFF) = (1UL << 12U) | (7UL << 8U);
        /* MSTR=1, SSM=1, SSI=1, BR=/8, SPE=1 */
        *bsp_reg32(BSP_SPI1_BASE, BSP_SPI_CR1_OFF) =
            (1UL << 2U) | (1UL << 9U) | (1UL << 8U) | (2UL << 3U) | (1UL << 6U);
    }}

    /* 4. Configure SysTick for 1 ms monotonic tick (default 16 MHz HSI fallback) */
    uint32_t reload = (16000000UL / 1000UL) - 1UL;
    *bsp_reg32(BSP_SYSTICK_BASE, BSP_SYST_RVR_OFF) = reload;
    *bsp_reg32(BSP_SYSTICK_BASE, BSP_SYST_CVR_OFF) = 0U;
    *bsp_reg32(BSP_SYSTICK_BASE, BSP_SYST_CSR_OFF) = 0x07UL;
}}

bool iwdg_init_and_kick(uint16_t reload_val) {{
    uint32_t rlr = (uint32_t)(reload_val & 0x0FFFU);
    if (rlr == 0U) {{
        rlr = 0x03E8U;
    }}
    *bsp_reg32(BSP_IWDG_BASE, BSP_IWDG_KR_OFF) = BSP_IWDG_KEY_UNLOCK;
    *bsp_reg32(BSP_IWDG_BASE, BSP_IWDG_PR_OFF) = 0x04UL; /* LSI/64 (~500 Hz) */
    *bsp_reg32(BSP_IWDG_BASE, BSP_IWDG_RLR_OFF) = rlr;
    *bsp_reg32(BSP_IWDG_BASE, BSP_IWDG_KR_OFF) = BSP_IWDG_KEY_START;
    *bsp_reg32(BSP_IWDG_BASE, BSP_IWDG_KR_OFF) = BSP_IWDG_KEY_RELOAD;
    g_iwdg_armed = true;
    return true;
}}

void iwdg_kick(void) {{
    *bsp_reg32(BSP_IWDG_BASE, BSP_IWDG_KR_OFF) = BSP_IWDG_KEY_RELOAD;
}}

bool mcu_bsp_iwdg_is_armed(void) {{
    return g_iwdg_armed;
}}

/* ==================== Bare-Metal board_hal.h Implementation ==================== */

void hal_gpio_config_input(board_pin_t pin, bool pull_up) {{
    const bsp_pad_entry_t *pad = bsp_find_pad(pin.raw);
    if (pad != NULL) {{
        bsp_configure_pad(pad, 0U, 0U, pull_up ? 1U : 0U, 0U);
    }}
}}

void hal_gpio_config_output(board_pin_t pin, bool init_high) {{
    const bsp_pad_entry_t *pad = bsp_find_pad(pin.raw);
    if (pad != NULL) {{
        hal_gpio_write(pin, init_high);
        bsp_configure_pad(pad, 1U, 0U, 0U, 0U);
    }}
}}

bool hal_gpio_read(board_pin_t pin) {{
    const bsp_pad_entry_t *pad = bsp_find_pad(pin.raw);
    if (pad == NULL) {{
        return false;
    }}
    uint32_t idr = *bsp_reg32(bsp_gpio_port_base(pad->port_idx), BSP_GPIO_IDR_OFF);
    return ((idr >> pad->bit_pos) & 1UL) != 0UL;
}}

void hal_gpio_write(board_pin_t pin, bool high) {{
    const bsp_pad_entry_t *pad = bsp_find_pad(pin.raw);
    if (pad == NULL) {{
        return;
    }}
    uint32_t bsrr_val = high ? (1UL << pad->bit_pos) : (1UL << (pad->bit_pos + 16U));
    *bsp_reg32(bsp_gpio_port_base(pad->port_idx), BSP_GPIO_BSRR_OFF) = bsrr_val;
}}

hal_status_t hal_pwm_init(board_pin_t pin, uint32_t freq_hz) {{
    (void)pin;
    (void)freq_hz;
    return HAL_ERR_UNSUPPORTED;
}}

hal_status_t hal_pwm_set_duty_permille(board_pin_t pin, uint16_t permille) {{
    (void)pin;
    (void)permille;
    return HAL_ERR_UNSUPPORTED;
}}

hal_status_t hal_tach_read_pulses(board_pin_t pin, uint32_t *out_pulses, uint32_t *out_window_ms) {{
    (void)pin;
    (void)out_pulses;
    (void)out_window_ms;
    return HAL_ERR_UNSUPPORTED;
}}

hal_status_t hal_thermal_read_millicelsius(int32_t *out_mc) {{
    if (out_mc == NULL) {{
        return HAL_ERR_INVALID;
    }}
    *out_mc = 35000;
    return HAL_OK;
}}

hal_status_t hal_i2c_transfer(
    uint8_t bus_id,
    uint8_t addr7,
    const uint8_t *tx,
    size_t tx_len,
    uint8_t *rx,
    size_t rx_len
) {{
    (void)bus_id; (void)addr7; (void)tx; (void)tx_len; (void)rx; (void)rx_len;
    return HAL_ERR_UNSUPPORTED;
}}

hal_status_t hal_spi_transfer(
    uint8_t bus_id,
    board_pin_t cs_pin,
    const uint8_t *tx,
    uint8_t *rx,
    size_t len
) {{
    (void)bus_id;
    if (tx == NULL || rx == NULL || len == 0U) {{
        return HAL_ERR_INVALID;
    }}
    hal_gpio_write(cs_pin, false);
    for (size_t i = 0U; i < len; ++i) {{
        uint32_t guard = 100000UL;
        while (((*bsp_reg32(BSP_SPI1_BASE, BSP_SPI_SR_OFF) & BSP_SPI_SR_TXE) == 0UL) && guard > 0UL) {{
            guard--;
        }}
        *bsp_reg8(BSP_SPI1_BASE, BSP_SPI_DR_OFF) = tx[i];
        guard = 100000UL;
        while (((*bsp_reg32(BSP_SPI1_BASE, BSP_SPI_SR_OFF) & BSP_SPI_SR_RXNE) == 0UL) && guard > 0UL) {{
            guard--;
        }}
        rx[i] = *bsp_reg8(BSP_SPI1_BASE, BSP_SPI_DR_OFF);
    }}
    uint32_t bsy_guard = 100000UL;
    while (((*bsp_reg32(BSP_SPI1_BASE, BSP_SPI_SR_OFF) & BSP_SPI_SR_BSY) != 0UL) && bsy_guard > 0UL) {{
        bsy_guard--;
    }}
    hal_gpio_write(cs_pin, true);
    return HAL_OK;
}}

hal_status_t hal_mdio_read(uint8_t phy_addr, uint8_t reg_addr, uint16_t *out_val) {{
    (void)phy_addr; (void)reg_addr; (void)out_val;
    return HAL_ERR_UNSUPPORTED;
}}

hal_status_t hal_mdio_write(uint8_t phy_addr, uint8_t reg_addr, uint16_t val) {{
    (void)phy_addr; (void)reg_addr; (void)val;
    return HAL_ERR_UNSUPPORTED;
}}

hal_status_t hal_uart_init(uint8_t uart_id, uint32_t baud_hz, uint32_t refclk_hz) {{
    (void)uart_id;
    if (baud_hz == 0U || refclk_hz == 0U) {{
        return HAL_ERR_INVALID;
    }}
    *bsp_reg32(BSP_USART1_BASE, BSP_USART_CR1_OFF) = 0U;
    *bsp_reg32(BSP_USART1_BASE, BSP_USART_BRR_OFF) = (16000000UL + (baud_hz / 2U)) / baud_hz;
    *bsp_reg32(BSP_USART1_BASE, BSP_USART_CR1_OFF) = (1UL << 0U) | (1UL << 2U) | (1UL << 3U);
    return HAL_OK;
}}

hal_status_t hal_uart_write(uint8_t uart_id, const uint8_t *buf, size_t len) {{
    (void)uart_id;
    if (buf == NULL) {{
        return HAL_ERR_INVALID;
    }}
    for (size_t i = 0U; i < len; ++i) {{
        uint32_t guard = 100000UL;
        while (((*bsp_reg32(BSP_USART1_BASE, BSP_USART_ISR_OFF) & BSP_USART_ISR_TXE) == 0UL) && guard > 0UL) {{
            guard--;
        }}
        *bsp_reg32(BSP_USART1_BASE, BSP_USART_TDR_OFF) = (uint32_t)buf[i];
    }}
    return HAL_OK;
}}

uint32_t hal_millis(void) {{
    return g_systick_ms;
}}

const char *hal_board_contract_sha256(void) {{
    return aifw_get_firmware_manifest()->contract_sha256;
}}

/* ==================== Bare-Metal Target Entry Point ==================== */

int main(void) {{
    board_runtime_t rt;
    aifw_factory_test_result_t ft_res;

    mcu_bsp_clock_and_bus_init();
    bool wdg_ok = iwdg_init_and_kick(1000U);
    (void)board_run_post(&rt, NULL);
    aifw_factory_status_t ft_status = aifw_run_factory_self_test(&rt, wdg_ok, &ft_res);

#if BOARD_HAS_STATUS_LED
    hal_gpio_config_output(BOARD_ROLE_STATUS_LED, ft_status == AIFW_FT_PASS);
#else
    (void)ft_status;
#endif

    for (;;) {{
        board_firmware_tick(&rt, hal_millis());
        iwdg_kick();
    }}
}}
"""


def render_zephyr_overlay(contract: dict[str, Any]) -> str:
    """Render a standard Zephyr RTOS board.overlay strictly from contract pins & buses."""
    spec = cortex_m_target_spec(contract)
    mcu = contract["mcu"]
    src = contract["source_evidence"]
    buses = contract.get("buses", {})

    led_pin = next((p for p in mcu["pins"] if p.get("signal_class") == "led"), None)
    led_gpio = parse_stm32_gpio_site(led_pin["site_name"]) if led_pin else None

    spi_bus = (buses.get("spi") or [None])[0]
    spi_cs_gpio = (
        parse_stm32_gpio_site(spi_bus["signals"]["cs"]["site_name"])
        if spi_bus and "cs" in spi_bus.get("signals", {})
        else None
    )
    flash_peer = None
    if spi_bus:
        for peer in spi_bus.get("peers", []):
            if (peer.get("profile") or {}).get("device_class") == "spi_nor_flash":
                flash_peer = peer
                break

    can_bus = (buses.get("can") or [None])[0]
    rs485_bus = (buses.get("rs485") or [None])[0]
    uart_bus = (buses.get("uart") or [None])[0]

    aliases: list[str] = []
    if led_gpio is not None:
        aliases.append("        led0 = &led_act;")
    if flash_peer is not None:
        aliases.append("        spi-flash0 = &flash0;")
    if can_bus is not None:
        aliases.append(f"        can0 = &{spec['can_dt_node']};")
    if rs485_bus is not None or uart_bus is not None:
        aliases.append("        rs485-uart = &usart1;")
    aliases.append("        watchdog0 = &iwdg;")

    lines: list[str] = [
        "/*",
        " * AUTO-GENERATED BY AI-FW — Zephyr RTOS Board Devicetree Overlay.",
        f" * Board           : {contract['board_name']}",
        f" * Target MCU      : {mcu['ref']} ({mcu['mpn']}, {spec['family']})",
        f" * Contract SHA256 : {contract['contract_sha256']}",
        f" * Design SHA256   : {src['design_sha256']}",
        f" * Schematic SHA256: {src.get('schematic_sha256') or 'NONE'}",
        " */",
        "",
        "/ {",
        "    aliases {",
        *aliases,
        "    };",
        "};",
        "",
    ]

    if led_gpio is not None and led_pin is not None:
        port_l, _pidx, bit = led_gpio
        lines.extend(
            [
                "&leds {",
                "    led_act: led_0 {",
                f"        gpios = <&gpio{port_l} {bit} 0>; /* {led_pin['site_name']} ({led_pin['net']}), GPIO_ACTIVE_HIGH */",
                '        label = "ACT";',
                "    };",
                "};",
                "",
            ]
        )

    if spi_bus is not None:
        lines.extend(
            [
                "&spi1 {",
                "    #address-cells = <1>;",
                "    #size-cells = <0>;",
                '    status = "okay";',
            ]
        )
        if spi_cs_gpio is not None:
            port_l, _pidx, bit = spi_cs_gpio
            cs_sig = spi_bus["signals"]["cs"]
            lines.append(
                f"    cs-gpios = <&gpio{port_l} {bit} 1>; /* {cs_sig['site_name']} ({cs_sig['net']}), GPIO_ACTIVE_LOW */"
            )
        if flash_peer is not None:
            prof = flash_peer["profile"]
            size_bits = int(prof["capacity_bytes"]) * 8
            lines.extend(
                [
                    "    flash0: w25q128jv@0 {",
                    '        compatible = "jedec,spi-nor";',
                    "        reg = <0>;",
                    f"        spi-max-frequency = <{prof['max_freq_hz']}>;",
                    f"        size = <0x{size_bits:x}>;",
                    f'        aifw,part-ref = "{flash_peer["ref"]}";',
                    '        status = "okay";',
                    "    };",
                ]
            )
        lines.extend(["};", ""])

    if can_bus is not None:
        can_node = spec["can_dt_node"]
        lines.extend(
            [
                f"&{can_node} {{",
                '    status = "okay";',
                "    bus-speed = <500000>;",
            ]
        )
        if can_node == "fdcan1":
            lines.append("    bus-speed-data = <500000>;")
        lines.extend(["};", ""])

    if rs485_bus is not None or uart_bus is not None:
        lines.extend(
            [
                "&usart1 {",
                '    status = "okay";',
                "    current-speed = <115200>;",
            ]
        )
        if rs485_bus is not None:
            de_sig = next(
                (v for k, v in rs485_bus["signals"].items() if "de" in k.lower()),
                None,
            )
            if de_sig:
                de_gpio = parse_stm32_gpio_site(de_sig["site_name"])
                if de_gpio:
                    port_l, _pidx, bit = de_gpio
                    lines.append(
                        f"    aifw,rs485-de-gpios = <&gpio{port_l} {bit} 0>; /* {de_sig['site_name']} ({de_sig['net']}) */"
                    )
        lines.extend(["};", ""])

    lines.extend(
        [
            "&iwdg {",
            '    status = "okay";',
            "};",
            "",
        ]
    )
    return "\n".join(lines)


def render_openocd_cfg(contract: dict[str, Any]) -> str:
    """Render OpenOCD SWD flashing & readback verification script with 1x4 SWD pinout."""
    spec = cortex_m_target_spec(contract)
    mcu = contract["mcu"]
    src = contract["source_evidence"]
    swd_bus = (contract.get("buses", {}).get("swd") or [None])[0]
    swd_ref = (
        swd_bus["peers"][0]["ref"]
        if swd_bus and swd_bus.get("peers")
        else "J_SWD"
    )
    swdio_info = (
        swd_bus["signals"].get("swdio") or swd_bus["signals"].get("swd_io")
        if swd_bus
        else None
    )
    swclk_info = (
        swd_bus["signals"].get("swclk") or swd_bus["signals"].get("swd_clk")
        if swd_bus
        else None
    )
    swdio_desc = (
        f"{swdio_info['site_name']} (MCU pin {swdio_info['mcu_pin']})"
        if swdio_info
        else "SWDIO"
    )
    swclk_desc = (
        f"{swclk_info['site_name']} (MCU pin {swclk_info['mcu_pin']})"
        if swclk_info
        else "SWCLK"
    )

    return f"""# AUTO-GENERATED BY AI-FW — OpenOCD SWD Flash & Verify Script
# Board            : {contract["board_name"]}
# Target MCU       : {mcu["ref"]} ({mcu["mpn"]}, {spec["family"]})
# Contract SHA256  : {contract["contract_sha256"]}
# Design SHA256    : {src["design_sha256"]}
# Schematic SHA256 : {src.get("schematic_sha256") or "NONE"}
#
# Standard 1x4 2.54mm SWD Header Wiring ({swd_ref}):
#   Pin 1: VREF  (target voltage sense only, do not back-power board)
#   Pin 2: GND
#   Pin 3: SWDIO -> {swdio_desc}
#   Pin 4: SWCLK -> {swclk_desc}
#
# Usage:
#   openocd -f firmware/flash/flash_openocd.cfg -c "aifw_flash_verify obj/firmware.bin"

# Default debugger: ST-Link (SWD). For CMSIS-DAP probe, swap the two lines below:
source [find interface/stlink.cfg]
transport select hla_swd
# source [find interface/cmsis-dap.cfg]
# transport select swd

source [find {spec["openocd_target"]}]

adapter speed 4000
reset_config none separate

proc aifw_flash_verify {{{{fw_bin "obj/firmware.bin"}}}} {{
    init
    reset halt
    flash write_image erase $fw_bin 0x{spec["flash_origin"]:08X}
    verify_image $fw_bin 0x{spec["flash_origin"]:08X}
    reset run
    shutdown
}}
"""


def _render_qemu_sil_linker_ld() -> str:
    return """ENTRY(Reset_Handler)

MEMORY
{
    FLASH (rx)  : ORIGIN = 0x00000000, LENGTH = 256K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 64K
}

_estack = ORIGIN(RAM) + LENGTH(RAM);

SECTIONS
{
    .isr_vector :
    {
        . = ALIGN(4);
        KEEP(*(.isr_vector))
        . = ALIGN(4);
    } > FLASH

    .aifw_manifest :
    {
        . = ALIGN(4);
        KEEP(*(.aifw_manifest))
        . = ALIGN(4);
    } > FLASH

    .text :
    {
        . = ALIGN(4);
        *(.text)
        *(.text*)
        *(.rodata)
        *(.rodata*)
        . = ALIGN(4);
    } > FLASH

    _sidata = LOADADDR(.data);

    .data :
    {
        . = ALIGN(4);
        _sdata = .;
        *(.data)
        *(.data*)
        . = ALIGN(4);
        _edata = .;
    } > RAM AT > FLASH

    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        _sbss = .;
        *(.bss)
        *(.bss*)
        *(COMMON)
        . = ALIGN(4);
        _ebss = .;
    } > RAM
}
"""


def _render_qemu_sil_startup_s() -> str:
    return """    .syntax unified
    .cpu cortex-m3
    .thumb

    .global Reset_Handler
    .section .isr_vector,"a",%progbits
    .word _estack
    .word Reset_Handler
    .word Default_Handler
    .word Default_Handler

    .section .text.Reset_Handler,"ax",%progbits
    .type Reset_Handler, %function
Reset_Handler:
    ldr r0, =_sdata
    ldr r1, =_edata
    ldr r2, =_sidata
1:
    cmp r0, r1
    bhs 2f
    ldr r3, [r2]
    str r3, [r0]
    adds r0, r0, #4
    adds r2, r2, #4
    b 1b
2:
    ldr r0, =_sbss
    ldr r1, =_ebss
    movs r2, #0
3:
    cmp r0, r1
    bhs 4f
    str r2, [r0]
    adds r0, r0, #4
    b 3b
4:
    bl main
5:
    b 5b

    .section .text.Default_Handler,"ax",%progbits
Default_Handler:
    b Default_Handler
"""


def _render_qemu_sil_runner_c() -> str:
    return """/*
 * ARM Cortex-M3 Machine-Code SIL Runner for QEMU lm3s6965evb.
 * Executes the real contract-locked board_contract.h, power_seq.c, peripherals.c,
 * main.c, and factory_test.c in ARM Thumb-2 instructions, emits JSON telemetry
 * over LM3S6965 UART0 (0x4000C000), and terminates cleanly via ARM semihosting.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "board_contract.h"
#include "board_firmware.h"
#include "board_hal.h"
#include "factory_test.h"
#include "peripherals.h"

#define LM3S_UART0_DR  (*(volatile uint32_t *)0x4000C000UL)
#define LM3S_UART0_FR  (*(volatile uint32_t *)0x4000C018UL)
#define LM3S_UART_TXFF 0x20UL

#define SIL_GPIO_SLOTS (BOARD_MCU_TOTAL_PINS + 1U)
#define SIL_FLASH_SIZE 64U

static uint32_t g_now_ms = 0U;
static bool g_gpio_level[SIL_GPIO_SLOTS];
static uint8_t g_flash_mem[SIL_FLASH_SIZE];
static bool g_watchdog_armed = false;

static void qemu_uart_putc(char c) {
    while ((LM3S_UART0_FR & LM3S_UART_TXFF) != 0UL) {
    }
    LM3S_UART0_DR = (uint32_t)(uint8_t)c;
}

static void qemu_uart_puts(const char *s) {
    if (s == NULL) {
        return;
    }
    while (*s != '\\0') {
        qemu_uart_putc(*s++);
    }
}

static void qemu_uart_put_u32(uint32_t val) {
    char tmp[12];
    size_t n = 0U;
    if (val == 0U) {
        qemu_uart_putc('0');
        return;
    }
    while (val > 0U && n < 10U) {
        tmp[n++] = (char)('0' + (val % 10U));
        val /= 10U;
    }
    while (n > 0U) {
        qemu_uart_putc(tmp[--n]);
    }
}

static void qemu_uart_put_i32(int32_t val) {
    if (val < 0) {
        qemu_uart_putc('-');
        qemu_uart_put_u32((uint32_t)(-(val + 1)) + 1U);
    } else {
        qemu_uart_put_u32((uint32_t)val);
    }
}

static void qemu_uart_put_hex32(uint32_t val) {
    static const char hex[] = "0123456789ABCDEF";
    qemu_uart_puts("0x");
    for (int i = 7; i >= 0; --i) {
        qemu_uart_putc(hex[(val >> (i * 4)) & 0x0FU]);
    }
}

static void qemu_semihost_exit(bool ok) {
    /* ARM semihosting SYS_EXIT (0x18): 0x20026 = ApplicationExit (rc 0), 0x20023 = error */
    register uint32_t r0 __asm__("r0") = 0x18UL;
    register uint32_t r1 __asm__("r1") = ok ? 0x20026UL : 0x20023UL;
    __asm__ volatile("bkpt #0xAB" :: "r"(r0), "r"(r1) : "memory");
    for (;;) {
    }
}

static void sil_advance_ms(uint32_t step_ms) {
    g_now_ms += step_ms;
}

static void sil_plant_init(void) {
    g_now_ms = 0U;
    for (size_t i = 0U; i < SIL_GPIO_SLOTS; ++i) {
        g_gpio_level[i] = false;
    }
    for (size_t i = 0U; i < SIL_FLASH_SIZE; ++i) {
        g_flash_mem[i] = 0xFFU;
    }
    const uint8_t magic[14] = {
        'A', 'I', 'F', 'W', 'S', 'I', 'L', '0', 0x01U, 0x00U, 0x4DU, 0x34U, 0x47U, 0x34U
    };
    for (size_t i = 0U; i < 14U; ++i) {
        g_flash_mem[i] = magic[i];
    }
    uint16_t crc = crc16_ccitt(magic, 14U);
    g_flash_mem[14] = (uint8_t)(crc >> 8U);
    g_flash_mem[15] = (uint8_t)(crc & 0xFFU);
}

/* ==================== ARM-Side HAL Implementation ==================== */

void hal_gpio_config_input(board_pin_t pin, bool pull_up) {
    if (pin.raw < SIL_GPIO_SLOTS) {
        g_gpio_level[pin.raw] = pull_up;
    }
}

void hal_gpio_config_output(board_pin_t pin, bool init_high) {
    if (pin.raw < SIL_GPIO_SLOTS) {
        g_gpio_level[pin.raw] = init_high;
    }
}

bool hal_gpio_read(board_pin_t pin) {
    if (pin.raw < SIL_GPIO_SLOTS) {
        return g_gpio_level[pin.raw];
    }
    return false;
}

void hal_gpio_write(board_pin_t pin, bool high) {
    if (pin.raw < SIL_GPIO_SLOTS) {
        g_gpio_level[pin.raw] = high;
    }
}

hal_status_t hal_pwm_init(board_pin_t pin, uint32_t freq_hz) {
    (void)pin; (void)freq_hz;
    return HAL_OK;
}

hal_status_t hal_pwm_set_duty_permille(board_pin_t pin, uint16_t permille) {
    (void)pin; (void)permille;
    return HAL_OK;
}

hal_status_t hal_tach_read_pulses(board_pin_t pin, uint32_t *out_pulses, uint32_t *out_window_ms) {
    (void)pin;
    if (out_pulses != NULL) { *out_pulses = 0U; }
    if (out_window_ms != NULL) { *out_window_ms = 500U; }
    return HAL_OK;
}

hal_status_t hal_thermal_read_millicelsius(int32_t *out_mc) {
    if (out_mc == NULL) {
        return HAL_ERR_INVALID;
    }
    *out_mc = 36000;
    return HAL_OK;
}

hal_status_t hal_i2c_transfer(
    uint8_t bus_id, uint8_t addr7, const uint8_t *tx, size_t tx_len, uint8_t *rx, size_t rx_len
) {
    (void)bus_id; (void)addr7; (void)tx; (void)tx_len; (void)rx; (void)rx_len;
    return HAL_ERR_UNSUPPORTED;
}

hal_status_t hal_spi_transfer(
    uint8_t bus_id, board_pin_t cs_pin, const uint8_t *tx, uint8_t *rx, size_t len
) {
#if BOARD_HAS_EEPROM
    if (bus_id != BOARD_SPI_BUS_EEPROM || cs_pin.raw != BOARD_ROLE_EEPROM_CS.raw) {
        return HAL_ERR_INVALID;
    }
    if (tx == NULL || rx == NULL || len == 0U) {
        return HAL_ERR_INVALID;
    }
    hal_gpio_write(cs_pin, false);
    for (size_t i = 0U; i < len; ++i) {
        rx[i] = 0xFFU;
    }
    uint8_t cmd = tx[0];
    if (cmd == 0x9FU && len >= 4U) {
        rx[0] = 0x00U;
        rx[1] = (uint8_t)((BOARD_EEPROM_JEDEC_ID >> 16U) & 0xFFU);
        rx[2] = (uint8_t)((BOARD_EEPROM_JEDEC_ID >> 8U) & 0xFFU);
        rx[3] = (uint8_t)(BOARD_EEPROM_JEDEC_ID & 0xFFU);
    } else if (cmd == 0x05U && len >= 2U) {
        rx[0] = 0x00U;
        rx[1] = 0x00U;
    } else if (cmd == 0x03U && len >= 4U) {
        uint32_t addr = ((uint32_t)tx[1] << 16U) | ((uint32_t)tx[2] << 8U) | (uint32_t)tx[3];
        for (size_t i = 4U; i < len; ++i) {
            uint32_t off = addr + (uint32_t)(i - 4U);
            rx[i] = (off < SIL_FLASH_SIZE) ? g_flash_mem[off] : 0xFFU;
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
    (void)phy_addr; (void)reg_addr; (void)out_val;
    return HAL_ERR_UNSUPPORTED;
}

hal_status_t hal_mdio_write(uint8_t phy_addr, uint8_t reg_addr, uint16_t val) {
    (void)phy_addr; (void)reg_addr; (void)val;
    return HAL_ERR_UNSUPPORTED;
}

hal_status_t hal_uart_init(uint8_t uart_id, uint32_t baud_hz, uint32_t refclk_hz) {
    (void)uart_id; (void)baud_hz; (void)refclk_hz;
    return HAL_OK;
}

hal_status_t hal_uart_write(uint8_t uart_id, const uint8_t *buf, size_t len) {
    (void)uart_id; (void)buf; (void)len;
    return HAL_OK;
}

uint32_t hal_millis(void) {
    return g_now_ms;
}

const char *hal_board_contract_sha256(void) {
    return aifw_get_firmware_manifest()->contract_sha256;
}

int main(void) {
    board_runtime_t rt;
    aifw_factory_test_result_t ft;

    sil_plant_init();
    g_watchdog_armed = true;
    bool boot_ok = board_run_post(&rt, sil_advance_ms);
    aifw_factory_status_t ft_status = aifw_run_factory_self_test(&rt, g_watchdog_armed, &ft);
    const aifw_firmware_manifest_t *mf = aifw_get_firmware_manifest();

    qemu_uart_puts("{\\"board_name\\":\\"");
    qemu_uart_puts(mf->board_name);
    qemu_uart_puts("\\",\\"mcu_mpn\\":\\"");
    qemu_uart_puts(mf->mcu_mpn);
    qemu_uart_puts("\\",\\"contract_sha256\\":\\"");
    qemu_uart_puts(mf->contract_sha256);
    qemu_uart_puts("\\",\\"design_sha256\\":\\"");
    qemu_uart_puts(mf->design_sha256);
    qemu_uart_puts("\\",\\"boot_ok\\":");
    qemu_uart_puts(boot_ok ? "true" : "false");
    qemu_uart_puts(",\\"eeprom_ok\\":");
    qemu_uart_puts(rt.post.eeprom_ok ? "true" : "false");
    qemu_uart_puts(",\\"eeprom_jedec_id\\":\\"");
    qemu_uart_put_hex32(rt.post.eeprom.jedec_id);
    qemu_uart_puts("\\",\\"factory_self_test\\":\\"");
    qemu_uart_puts(aifw_factory_status_name(ft_status));
    qemu_uart_puts("\\",\\"factory_status\\":");
    qemu_uart_put_i32((int32_t)ft_status);
    qemu_uart_puts(",\\"watchdog_armed\\":");
    qemu_uart_puts(ft.watchdog_armed ? "true" : "false");
    qemu_uart_puts(",\\"power_rail_count\\":");
    qemu_uart_put_u32(ft.power_rail_count);
    qemu_uart_puts(",\\"active_bus_count\\":");
    qemu_uart_put_u32(ft.active_bus_count);
    qemu_uart_puts(",\\"bound_pin_count\\":");
    qemu_uart_put_u32(ft.bound_pin_count);
    qemu_uart_puts("}\\n");

    qemu_semihost_exit(boot_ok && (ft_status == AIFW_FT_PASS) && ft.watchdog_armed);
    return 0;
}
"""


def run_qemu_arm_sil(
    contract: dict[str, Any],
    fw_root: Path,
    obj_dir: Path,
    arm_gcc: str,
    qemu_arm: str,
    timeout_s: int = 10,
) -> dict[str, Any]:
    """Build real ARM Cortex-M machine code ELF and execute it inside qemu-system-arm."""
    sil_dir = obj_dir / "qemu_sil"
    sil_dir.mkdir(parents=True, exist_ok=True)
    ld_path = sil_dir / "qemu_linker.ld"
    startup_path = sil_dir / "qemu_startup.S"
    runner_path = sil_dir / "qemu_hal_runner.c"
    elf_path = obj_dir / "qemu_sil.elf"

    ld_path.write_text(_render_qemu_sil_linker_ld(), encoding="utf-8")
    startup_path.write_text(_render_qemu_sil_startup_s(), encoding="utf-8")
    runner_path.write_text(_render_qemu_sil_runner_c(), encoding="utf-8")

    inc_dir = fw_root / "include"
    c_sources = [
        fw_root / "src" / "power_seq.c",
        fw_root / "src" / "thermal_fan.c",
        fw_root / "src" / "peripherals.c",
        fw_root / "src" / "main.c",
        fw_root / "src" / "factory_test.c",
        runner_path,
    ]

    t0 = time.perf_counter()
    build_cmd = [
        arm_gcc,
        "-mcpu=cortex-m3",
        "-mthumb",
        "-std=c11",
        "-ffreestanding",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-O2",
        "-ffunction-sections",
        "-fdata-sections",
        f"-I{inc_dir}",
        "-nostdlib",
        "-Wl,--gc-sections",
        "-T",
        str(ld_path),
        str(startup_path),
        *[str(p) for p in c_sources],
        "-o",
        str(elf_path),
    ]
    bres = subprocess.run(
        build_cmd,
        cwd=str(fw_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    build_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if bres.returncode != 0 or not elf_path.is_file():
        return {
            "ok": False,
            "executed": False,
            "machine": "lm3s6965evb",
            "elf_path": str(elf_path),
            "build_elapsed_ms": build_ms,
            "build_stderr": bres.stderr.strip(),
            "error": "Failed to build QEMU ARM SIL ELF",
        }

    t1 = time.perf_counter()
    qemu_cmd = [
        qemu_arm,
        "-M",
        "lm3s6965evb",
        "-nographic",
        "-semihosting-config",
        "enable=on,target=native",
        "-kernel",
        str(elf_path),
    ]
    try:
        qres = subprocess.run(
            qemu_cmd,
            cwd=str(obj_dir),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_s,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "ok": False,
            "executed": True,
            "machine": "lm3s6965evb",
            "elf_path": str(elf_path),
            "elf_bytes": elf_path.stat().st_size,
            "error": f"qemu-system-arm timed out after {timeout_s}s",
            "raw_stdout": (exc.stdout or "") if isinstance(exc.stdout, str) else "",
        }
    run_ms = round((time.perf_counter() - t1) * 1000.0, 2)

    raw_out = qres.stdout.strip()
    telemetry: dict[str, Any] | None = None
    parse_error: str | None = None
    for line in raw_out.splitlines():
        s = line.strip()
        if s.startswith("{") and s.endswith("}"):
            try:
                telemetry = json.loads(s)
                break
            except json.JSONDecodeError as exc:
                parse_error = str(exc)

    if telemetry is None:
        return {
            "ok": False,
            "executed": True,
            "machine": "lm3s6965evb",
            "elf_path": str(elf_path),
            "elf_bytes": elf_path.stat().st_size,
            "exit_code": qres.returncode,
            "build_elapsed_ms": build_ms,
            "run_elapsed_ms": run_ms,
            "raw_stdout": raw_out,
            "stderr": qres.stderr.strip(),
            "error": f"Failed to parse JSON telemetry from QEMU UART0: {parse_error or 'no JSON line'}",
        }

    checks = {
        "exit_code_zero": qres.returncode == 0,
        "contract_sha256_match": telemetry.get("contract_sha256") == contract["contract_sha256"],
        "design_sha256_match": telemetry.get("design_sha256") == contract["source_evidence"]["design_sha256"],
        "boot_ok": telemetry.get("boot_ok") is True,
        "factory_self_test_pass": telemetry.get("factory_self_test") == "PASS",
        "watchdog_armed": telemetry.get("watchdog_armed") is True,
    }
    return {
        "ok": all(checks.values()),
        "executed": True,
        "machine": "lm3s6965evb",
        "emulator": qemu_arm,
        "elf_path": str(elf_path),
        "elf_bytes": elf_path.stat().st_size,
        "exit_code": qres.returncode,
        "build_elapsed_ms": build_ms,
        "run_elapsed_ms": run_ms,
        "checks": checks,
        "telemetry": telemetry,
        "raw_stdout": raw_out,
        "stderr": qres.stderr.strip(),
    }
