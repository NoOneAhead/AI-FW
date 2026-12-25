# AI-FW

AI-native contract-locked embedded firmware development and Virtual Hardware-in-the-Loop (VHIL) verification repository. Designed as a peer MCP service alongside `AI-EDA`, `OpenHardwareAtlas`, and future `AI-MCAD`.

## Problem Solved

AI-generated embedded firmware typically fails in three ways:
1. **Pin hallucination** — inventing or drifting GPIO/bus pin numbers away from the real PCB netlist.
2. **Clock & peripheral conflicts** — driving conflicting pins, missing bus lines, or mismatched reference clocks.
3. **Write-without-verify** — emitting C/DTS snippets that are never compiled, sized, or dynamically tested under fault conditions.

## Architecture

1. **`aifw/contract.py` — Generic Hardware Truth Contract Extractor (`HardwareContract/1`)**
   - Reads any AI-EDA `design.json` (+ paired `schematic.json`), auto-detects the primary MCU/SoC/FPGA, extracts MCU pin bindings, power rails & regulator sequencing topology, clock tree, buses, and slave peripherals.
   - Runs pre-codegen static DRC (pin conflicts, design-vs-schematic mismatches, multi-driver contention, power/ground shorts, dangling nets, floating required peripheral pins, incomplete buses).
   - Seals `hardware_contract.json` with a canonical SHA256 hash lock (`contract_sha256`).
2. **`aifw/codegen.py` — Contract-Locked Firmware & Device Tree Generator**
   - Generates read-only `include/board_contract.h` with SHA256 lock and strong-typed `board_pin_t` handles so raw integers cannot be passed to HAL calls.
   - Generates contract-locked Linux Device Tree Source (`dts/<board>.dts`).
   - Generates freestanding C11 supervisory firmware (`power_seq.c`, `thermal_fan.c`, `peripherals.c`, `main.c`) and a register/bus-level VHIL harness (`vhil/`).
3. **`aifw/validator.py` — Static Pin-Contract Auditor + Real Build + VHIL Runner**
   - Scans every `.c`, `.h`, and `.dts` file for hardcoded bare pins, hallucinated symbols, tampered pins, and stale/tampered SHA256 contract hashes.
   - Compiles freestanding C11 object files (`gcc -std=c11 -ffreestanding -Wall -Wextra -Werror -O2`), extracts real Flash/RAM footprints (`size -A`) and symbol tables (`objdump -h/-t`), and honestly reports missing cross-compilers / QEMU / `dtc` as `not_installed`.
   - Runs a 7-scenario register/bus-level VHIL closed-loop testbench (power sequencing, W25Q128/PCF85063AT/DP83848/UART readback, 25 kHz thermal fan step response, rotor stall fault injection, V1V1 brownout injection, short+long power-button shutdown, and 3V3 PG startup timeout) and emits `validation_report.json` (`FirmwareValidationReport/1`).
4. **`aifw/mcp_server.py` — Standard stdio MCP Service**
   - Exposes `probe_toolchains`, `extract_hardware_contract`, `generate_firmware`, `audit_pin_contract`, `validate_firmware`, and `run_board_pipeline`.

## Quick Start

```powershell
# Run end-to-end closed loop on the flagship Raspberry Pi 5 8-layer board
python -m aifw run E:\Project\AI-EDA\build\raspberry-pi-5-8L\design.json --schematic E:\Project\AI-EDA\build\raspberry-pi-5-8L\schematic.json -o E:\Project\AI-FW\build\raspberry-pi-5-8L

# Start standard stdio MCP server
python -m aifw mcp

# Run positive & negative unit + MCP integration tests
pytest
```
