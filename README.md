# AI-FW

**Cryptographically Contract-Locked Embedded Firmware Generation, Bare-Metal Cross-Compilation, and QEMU/VHIL Verification**

[![Version](https://img.shields.io/badge/version-v1.0.0-blue.svg)](CHANGELOG.md)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)
[![Targets](https://img.shields.io/badge/targets-ARM64%20%7C%20Cortex--M4F-orange.svg)](#dual-architecture-production-pipelines)
[![QEMU SIL](https://img.shields.io/badge/QEMU%20ARM%20SIL-verified-brightgreen.svg)](#verified-dual-benchmark-results)
[![MCP Server](https://img.shields.io/badge/MCP-stdio%20server-purple.svg)](#mcp-server-integration)
[![Tests](https://img.shields.io/badge/tests-22%2F22%20passing-brightgreen.svg)](#testing)

**AI-FW** eliminates pin hallucination and "write-without-verify" firmware generation by binding every C header, bare-metal register driver, Device Tree node, Zephyr overlay, and OpenOCD flashing script to a **SHA256-sealed Hardware Truth Contract (`HardwareContract/1`)** extracted directly from [`AI-EDA`](https://github.com/NoOneAhead/AI-EDA) netlists and schematics, then validating the generated code with **real cross-compilers, `dtc`, bidirectional static auditing, 8-scenario fault-injection VHIL, and live `qemu-system-arm` ARM machine-code execution**.

---

## Why AI-FW?

Conventional LLM-generated embedded firmware fails in production for three structural reasons:

| Failure Mode | Typical AI Codegen | AI-FW Contract-Locked Enforcement |
|---|---|---|
| **Pin Hallucination** | Invents or drifts GPIO / bus pin numbers away from the real PCB netlist | Extracts pins strictly from `design.json` + `schematic.json`, seals them in SHA256-locked `board_contract.h`, wraps every pin in strong-typed `board_pin_t`, and blocks bare integer pins in `audit_pin_contract` |
| **Clock, Power & Bus Conflicts** | Misses pull-ups, swaps SDA/SCL, shorts rails, or fabricates nonexistent display/camera lanes | Runs pre-codegen static DRC (pin conflicts, multi-driver contention, power/ground shorts, floating IC pins, design-vs-schematic parity) and discloses partial bus wiring honestly (`partial_tmds_2lane` + `missing_signals`) |
| **Write-Without-Verify** | Emits untestable C/DTS snippets with hidden `libc` calls and syntax warnings | Compiles freestanding `-std=c11 -ffreestanding -Wall -Wextra -Werror -O2` across real host & target toolchains (`arm-none-eabi-gcc`, `aarch64-none-elf-gcc`, `dtc`), checks zero `libc` leaks, links flashable `.elf`/`.bin`/`.hex`, runs 8-scenario fault-injection VHIL, and executes ARM machine code inside `qemu-system-arm` |

---

## Full-Stack Hardware-Software Closed Loop

AI-FW operates as a peer MCP service alongside [`AI-EDA`](https://github.com/NoOneAhead/AI-EDA) (electronic design automation) and [`AI-MCAD`](https://github.com/NoOneAhead/AI-MCAD) (mechanical enclosure & thermal co-design), maintaining cryptographic SHA256 homology across electrical, thermal, mechanical, and firmware artifacts:

```mermaid
flowchart LR
    EDA["AI-EDA<br/>design.json + schematic.json<br/>+ thermal_power_budget.json"]
    MCAD["AI-MCAD<br/>Enclosure IR & Thermal SKU<br/>(Active PWM vs Passive CNC Armor)"]

    subgraph AIFW["AI-FW v1.0.0"]
        EXT["1. Contract Extractor & DRC<br/>HardwareContract/1 (SHA256-Locked)"]
        GEN["2. Multi-Target Codegen<br/>board_contract.h + C11 + DTS<br/>+ Cortex-M BSP/Linker/Zephyr/OpenOCD"]
        AUD["3. Bidirectional Static Audit<br/>Zero Bare Pins / Zero Tampering"]
        BLD["4. Real Cross-Compile & DTB<br/>arm-none-eabi / aarch64-none-elf / dtc"]
        SIM["5. Closed-Loop Verification<br/>8-Scenario VHIL + QEMU ARM SIL"]
    end

    OUT_CM["Cortex-M Deliverables<br/>firmware.elf / .bin / .hex (.aifw_manifest)<br/>zephyr/board.overlay + flash_openocd.cfg"]
    OUT_A64["ARM64 / Linux SBC Deliverables<br/>Freestanding .o + board.dtb (0 warn)<br/>Dual-SKU Thermal Control + POST"]

    EDA -->|"SHA256-locked netlist & thermal budget"| EXT
    MCAD <-->|"SKU_A Active PWM / SKU_B Passive Armor"| EXT
    EXT --> GEN --> AUD --> BLD --> SIM
    SIM --> OUT_CM
    SIM --> OUT_A64
```

---

## Core Capabilities

### 1. Generic `HardwareContract/1` Extraction & Pre-Codegen DRC (`aifw/contract.py`)
- Auto-detects primary controllers across `STM32G4`, `STM32F4`, `STM32F1`, `STM32G0`, `BCM2712`, `BCM2711`, `T113`, `ESP32`, `RP2040`, and `XC7` families with **zero board-name hardcoding**.
- Extracts MCU pin maps, power rails & regulator sequencing chains (`VIN` / `EN` / `PG`), clock trees, peripheral catalogs, and **15 generic bus classes**: `i2c`, `spi`, `uart`, `rmii`, `sdio`, `pwm_fan`, `pcie`, `usb`, `can`, `rs485`, `swd`, `ddr`, `hdmi`, `dsi`, and `csi`.
- **Engineering Honesty by Design**:
  - Evaluates HDMI differential lane completeness (`full_tmds_4lane` vs `partial_tmds_2lane`) and enumerates exact `missing_signals` (e.g., `["d1_p", "d1_n", "d2_p", "d2_n", "ddc_scl", "ddc_sda", "hpd"]`).
  - Automatically resolves shared connector control buses (`control_i2c`) when MIPI-DSI / MIPI-CSI connectors share an extracted I2C controller.
  - Verifies sibling `thermal_power_budget.json` `source_design_sha256` & `source_schematic_sha256` before accepting thermal profiles.
- Refuses code generation if any blocking DRC error exists (`pin_conflict`, `design_schematic_mismatch`, `power_ground_short`, `multi_driver_contention`, `dangling_net`, `floating_peripheral_pin`, `incomplete_bus`).

### 2. Dual-Architecture Production Pipelines (`aifw/codegen.py`, `aifw/cortex_m.py`)

#### ARM Cortex-M Bare-Metal Pipeline (e.g., `STM32G431CBU6`)
- **Startup & Linker (`arch/startup_cortex_m.S`, `arch/linker.ld`)**: Authentic Thumb-2 vector table, `.data` copy, `.bss` zero-init, MCU-family memory map (`FLASH 128K @ 0x08000000`, `RAM 32K @ 0x20000000`), and an immutable `KEEP(*(.aifw_manifest))` Flash section containing magic `0x41494657`, MCU MPN, `design_sha256`, `schematic_sha256`, and `contract_sha256` to prevent flashing wrong-board firmware.
- **Register-Level Minimal BSP, Watchdog & Factory Self-Test (`src/mcu_bsp.c`, `src/factory_test.c`)**: Pure freestanding C11 (`-Wall -Wextra -Werror`, zero third-party closed-source HAL) implementing STM32G4 RM0440 `RCC`/`GPIO`/`SPI1`/`USART1`/`FDCAN1`/`SysTick` initialization, `iwdg_init_and_kick()` (`IWDG @ 0x40003000`), and `aifw_run_factory_self_test()`.
- **Real Flashable Images**: Full `arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -nostdlib -Wl,--gc-sections` link producing `obj/firmware.elf`, `obj/firmware.bin`, and `obj/firmware.hex` with verified `.aifw_manifest` bytes inside `firmware.bin` and zero `libc` leaks.
- **Zephyr RTOS & OpenOCD Deliverables**: Standard `zephyr/board.overlay` (`aliases`, `&leds`, `&spi1`, `&fdcan1`, `&usart1`, `&iwdg` — validated through `dtc` with `0` warnings) and `flash/flash_openocd.cfg` (ST-Link / CMSIS-DAP SWD write + readback verify with documented 1×4 SWD pinout: `1=VREF, 2=GND, 3=SWDIO, 4=SWCLK`).
- **Real ARM Machine-Code SIL (`qemu-system-arm`)**: Compiles the exact contract-locked C sources + `.aifw_manifest` into `obj/qemu_sil.elf`, boots it in `qemu-system-arm -M lm3s6965evb -nographic -semihosting-config enable=on,target=native`, captures live UART0 (`0x4000C000`) JSON telemetry, and asserts `contract_sha256`, `design_sha256`, `boot_ok`, `factory_self_test == "PASS"`, `watchdog_armed`, and `exit_code == 0`.

#### ARM64 / Linux SBC Pipeline (e.g., `Raspberry Pi 5 BCM2712`)
- **Real ARM64 Freestanding Cross-Compilation**: Compiles `power_seq.c`, `thermal_fan.c`, `peripherals.c`, and `main.c` via `aarch64-none-elf-gcc -std=c11 -ffreestanding -Wall -Wextra -Werror -O2` with `0` warnings and `0` hosted `libc` leaks.
- **Dual-SKU Thermal Control**: Supports `SKU_A_ACTIVE_PWM` (25 kHz PWM + TACH closed-loop stall detection & kick-retry) and `SKU_B_PASSIVE_CNC_ARMOR` (zero false stall faults without fan + 75 °C soft / 85 °C critical throttling).
- **Zero-Warning Linux Device Tree (`dts/<board>.dts` -> `obj/board.dtb`)**: Emits clocks, regulators, `gpio-leds`, `gpio-keys`, `pwm-fan`, `thermal-zones`, `i2c1` + RTC, `spi` + W25Q128 NOR flash, `eth0` RMII + DP83848 PHY, `mmc_wifi`, `mmc_sd`, `pcie0`, `uart0`/`dbg_uart`, and display/camera nodes (`hdmi0`, `hdmi1`, `dsi0`, `csi0`), verified to `0` warnings by `dtc`.

### 3. Bidirectional Tamper-Proof Audit & 8-Scenario VHIL (`aifw/validator.py`)
- Scans every `.c`, `.h`, and `.dts` artifact to block bare numeric pin literals, hallucinated `BOARD_PIN_*`/`BOARD_SIG_*` symbols, pin swaps (even between two valid MCU pins), hallucinated `aifw,part-ref` references, fabricated `aifw,signal-coverage`, and stale/tampered SHA256 hashes.
- Executes an 8-scenario fault-injection VHIL testbench: power sequencing, peripheral ID/CRC readback (W25Q128/PCF85063AT/DP83848/UART), thermal fan step response, rotor stall fault injection, V1V1 brownout injection, short+long power-button shutdown, 3V3 PG timeout fault injection, and passive CNC armor dual-SKU verification.

---

## Verified Dual-Benchmark Results

Measured on the `v1.0.0` codebase with `arm-none-eabi-gcc 14.2.1`, `aarch64-none-elf-gcc 14.2.1`, `dtc 1.6.1`, `gcc 16.1.0`, and `qemu-system-arm 11.2.0`:

| Benchmark Board | Primary MCU (Arch) | Static DRC / Audit | Target Build Footprint | DTB / Zephyr Overlay (`dtc 1.6.1`) | Dynamic Verification |
|---|---|---|---|---|---|
| **`stm32-industrial-can-rs485-usbc-4L`** | `STM32G431CBU6` (`arm-cortex-m4`) | `0` err / `0` warn<br/>`0` audit violations (`18` files) | **`.bin` = `3,256 B` (`2.484%` of 128 KB Flash)**<br/>**RAM = `8 B` (`0.024%` of 32 KB SRAM)**<br/>`.elf` = `10,844 B`, `.hex` = `9,228 B`<br/>`.aifw_manifest` SHA256 verified, `0` libc leaks | `board.dtb` = `2,156 B` (`0` warn)<br/>`zephyr/board.overlay` = `1,987 B` dtbo (`0` warn)<br/>`flash_openocd.cfg` verified | **`qemu-system-arm` SIL: PASS** (`exit_code=0`, UART0 JSON SHA256 + `factory_self_test=PASS` + `watchdog_armed=true`)<br/>**VHIL: `8/8` PASS** |
| **`raspberry-pi-5-8L`** | `BCM2712-FCBGA256` (`aarch64`) | `0` err / `0` warn<br/>`0` audit violations (`14` files) | **ARM64 Flash = `6,429 B`**, **RAM = `0 B`**<br/>(`text=5,440 B`, `rodata=989 B`)<br/>`0` err / `0` warn / `0` libc leaks | **`board.dtb` = `7,514 B` (`0` warn)**<br/>Includes `thermal-zones`, `hdmi0`, `hdmi1`, `dsi0`, `csi0`, `pcie0`, `eth0` | **VHIL: `8/8` PASS** (incl. active PWM stall retry & SKU B passive armor) |

---

## Installation & Quick Start

### 1. Install AI-FW

```bash
git clone https://github.com/NoOneAhead/AI-FW.git
cd AI-FW
python -m pip install -e .
```

### 2. Probe Installed Toolchains

AI-FW honestly probes host and cross-compilation tools without fabricating absent binaries:

```bash
python -m aifw toolchains
```

### 3. Run End-to-End Hardware-to-Firmware Pipeline

```bash
# ARM Cortex-M bare-metal board (produces .elf/.bin/.hex, Zephyr overlay, OpenOCD cfg & runs QEMU ARM SIL)
python -m aifw run <path/to/AI-EDA>/build/stm32-industrial-can-rs485-usbc-4L/design.json \
  -o ./build/stm32-industrial-can-rs485-usbc-4L

# ARM64 / Linux SBC board (produces ARM64 objects, zero-warning board.dtb & runs 8/8 VHIL)
python -m aifw run <path/to/AI-EDA>/build/raspberry-pi-5-8L/design.json \
  -o ./build/raspberry-pi-5-8L
```

Individual pipeline stages are also available:

```bash
python -m aifw extract  <design.json> -o ./build/hardware_contract.json
python -m aifw generate ./build/hardware_contract.json -o ./build/firmware
python -m aifw audit    ./build/hardware_contract.json ./build/firmware
python -m aifw validate ./build/hardware_contract.json ./build/firmware -o ./build/validation_report.json
```

---

## MCP Server Integration

AI-FW ships a standard `stdio` Model Context Protocol server (`aifw-mcp` / `python -m aifw mcp`). Add it to your MCP client's `mcp_config.json`:

```json
{
  "mcpServers": {
    "AI-FW": {
      "command": "python",
      "args": ["-m", "aifw", "mcp"]
    }
  }
}
```

### Exposed MCP Tools

| Tool | Access | Description |
|---|---|---|
| `probe_toolchains` | Read-only | Probes host `gcc`/`size`/`objdump`, `arm-none-eabi-gcc`, `aarch64-none-elf-gcc`, `dtc`, and `qemu-system-*`, honestly reporting missing tools as `not_installed`. |
| `extract_hardware_contract` | Write | Extracts SHA256-sealed `HardwareContract/1` from `design.json` (+ paired `schematic.json` and `thermal_power_budget.json`) and runs static DRC. |
| `generate_firmware` | Write | Generates contract-locked `board_contract.h`, C11 firmware, Linux `.dts`, VHIL harness, and (for Cortex-M targets) bare-metal startup/linker/BSP/Zephyr/OpenOCD artifacts. |
| `audit_pin_contract` | Read-only | Statically audits all `.c`/`.h`/`.dts` files to block hardcoded bare pins, hallucinated symbols/refs, coverage tampering, and SHA256 mismatches. |
| `validate_firmware` | Write | Executes static audit, real freestanding host & target cross-compilation, `dtc` DTB/overlay build, bare-metal `.elf`/`.bin`/`.hex` link, QEMU ARM SIL, and 8-scenario VHIL. |
| `run_board_pipeline` | Write | Runs the complete extract -> generate -> audit -> compile -> QEMU SIL / VHIL closed loop in a single structured call. |

---

## Testing

```bash
python -m pip install -e ".[test]"

# Automatically discovers sibling ../AI-EDA/build or uses AI_EDA_ROOT
pytest -v
```

The test suite (`22/22` passing) covers contract extraction & DRC fault detection, HDMI/DSI/CSI extraction and 4-lane coverage classification, Cortex-M bare-metal `.elf`/`.bin`/`.hex` + `.aifw_manifest` verification, live `qemu-system-arm` SIL execution, Zephyr overlay `dtc` validation, ARM64 RPi5 zero-warning DTB + 8/8 VHIL, stdio MCP end-to-end execution, and negative tamper-interception tests.

---

> [!IMPORTANT]
> **Honest Engineering Scope & Limitations**
> - **Linux SBC / ARM64 Scope**: For application-processor boards (such as `BCM2712` Raspberry Pi 5), AI-FW generates a contract-locked bare-metal bring-up/supervisory framework (`power_seq`, `thermal_fan`, peripheral POST) and a verified Linux Device Tree skeleton (`board.dtb`) with honest lane-coverage metadata (e.g., `partial_tmds_2lane`). It does **not** replace a full mainline Linux kernel DRM/KMS, PCIe, or RP1 southbridge driver stack.
> - **Physical Bench Verification (`measured: false`)**: ARM Cortex-M bare-metal `.elf`/`.bin`/`.hex` firmware is genuinely compiled, linked, `.aifw_manifest`-verified, and executed at the ARM Thumb-2 instruction level in `qemu-system-arm` SIL (`lm3s6965evb`). Physical PCB SWD flashing via ST-Link/CMSIS-DAP and oscilloscope/logic-analyzer hardware-in-the-loop (HIL) bench measurements have not yet been performed on fabricated silicon (`measured: false`).

---

## Contributing & License

- Contributions are welcome — please see [CONTRIBUTING.md](CONTRIBUTING.md) and [CHANGELOG.md](CHANGELOG.md).
- Licensed under the [MIT License](LICENSE).
