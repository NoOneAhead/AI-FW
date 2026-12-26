# Changelog

All notable changes to **AI-FW** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added
- **Generic Hardware Truth Contract Extractor (`HardwareContract/1`)** (`aifw/contract.py`):
  - Auto-detects primary MCU/SoC/FPGA controllers across `BCM2712`, `BCM2711`, `STM32G4`, `STM32F4`, `STM32F1`, `STM32G0`, `T113`, `ESP32`, `RP2040`, and `XC7` families directly from [`AI-EDA`](https://github.com/NoOneAhead/AI-EDA) `design.json` + `schematic.json` + optional `thermal_power_budget.json`.
  - Extracts MCU pin maps, power rail sequencing trees, clock sources, slave peripherals, and 15 generic bus classes (`i2c`, `spi`, `uart`, `rmii`, `sdio`, `pwm_fan`, `pcie`, `usb`, `can`, `rs485`, `swd`, `ddr`, `hdmi`, `dsi`, `csi`), including honest HDMI `signal_coverage` (`partial_tmds_*` / `full_tmds_4lane`) + `missing_signals` reporting and shared-peer `control_i2c` resolution for MIPI-DSI/CSI.
  - Pre-codegen static DRC catching pin conflicts, design-vs-schematic mismatches, power/ground shorts, multi-driver contention, dangling nets, floating required peripheral pins, and incomplete bus wiring.
  - Canonical SHA256 hash sealing (`contract_sha256`) with strict upstream `thermal_power_budget.json` SHA256 verification.
- **Contract-Locked Firmware & Linux Device Tree Generator** (`aifw/codegen.py`):
  - Generates read-only `include/board_contract.h` with SHA256 hash locks, strong-typed `board_pin_t` handles, compile-time `_Static_assert` guards, and dual-SKU thermal profile constants (`SKU_A_ACTIVE_PWM` / `SKU_B_PASSIVE_CNC_ARMOR`).
  - Generates freestanding C11 supervisory firmware (`power_seq.c`, `thermal_fan.c`, `peripherals.c`, `main.c`) and an 8-scenario fault-injection VHIL harness (`vhil/`).
  - Generates warning-free Linux Device Tree Source (`dts/<board>.dts`) with `thermal-zones`, `pwm-fan`, `gpio-keys`, `gpio-leds`, clocks, regulators, SPI/I2C/RMII/SDIO/PCIe/UART, and display/camera (`hdmi`, `dsi`, `csi`) nodes.
- **Full ARM Cortex-M Bare-Metal Production Chain & QEMU Machine-Code SIL** (`aifw/cortex_m.py`, `aifw/validator.py`):
  - Generates Thumb-2 startup assembly (`arch/startup_cortex_m.S`), MCU-family linker script (`arch/linker.ld`) with pinned `.aifw_manifest` SHA256 Flash section, RM0440 register-level BSP + IWDG independent watchdog (`src/mcu_bsp.c`), and production factory self-test (`src/factory_test.c`).
  - Generates standard Zephyr RTOS `zephyr/board.overlay` (verified through `dtc` with `0` warnings) and 1×4 SWD OpenOCD flash/verify script (`flash/flash_openocd.cfg`).
  - Links standalone flashable `obj/firmware.elf`, `obj/firmware.bin`, and `obj/firmware.hex` using `arm-none-eabi-gcc` + `arm-none-eabi-objcopy` with `-nostdlib -Wl,--gc-sections`, verifying Flash/RAM percentages and raw `.aifw_manifest` SHA256 bytes inside `firmware.bin`.
  - Executes real ARM Thumb-2 machine code in `qemu-system-arm` (`lm3s6965evb`) with live UART0 JSON telemetry and semihosting exit verification (`qemu_arm_sil`).
- **Bidirectional Static Pin/Hash/DTS Auditor & Real Cross-Compilation Validator** (`aifw/validator.py`):
  - Audits all `.c`, `.h`, and `.dts` files for bare numeric pins, hallucinated symbols, tampered pin numbers, swapped display/camera pins, hallucinated `aifw,part-ref` refs, fabricated `aifw,signal-coverage`, and stale SHA256 hashes.
  - Real `gcc`, `aarch64-none-elf-gcc`, `arm-none-eabi-gcc`, `size`, `objdump`, and `dtc` execution with zero hosted `libc` leak enforcement and honest `not_installed` reporting for absent tools.
- **Standard stdio MCP Server & CLI** (`aifw/mcp_server.py`, `aifw/__main__.py`):
  - Exposes 6 structured MCP tools (`probe_toolchains`, `extract_hardware_contract`, `generate_firmware`, `audit_pin_contract`, `validate_firmware`, `run_board_pipeline`) peer-composable with [`AI-EDA`](https://github.com/NoOneAhead/AI-EDA) and [`AI-MCAD`](https://github.com/NoOneAhead/AI-MCAD).
  - Cross-platform portable test suite (`22/22` tests passing across STM32G431CBU6, Raspberry Pi 5 8L, Linux SBC, negative tamper interception, QEMU ARM SIL, and stdio MCP).
