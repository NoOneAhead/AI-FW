"""Real stdio MCP integration tests for AI-FW server."""

from __future__ import annotations

import asyncio
import re
import shutil
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

REPO_ROOT = Path(__file__).resolve().parents[1]
RPI5_DESIGN = Path(r"E:\Project\AI-EDA\build\raspberry-pi-5-8L\design.json")
RPI5_SCHEMATIC = Path(r"E:\Project\AI-EDA\build\raspberry-pi-5-8L\schematic.json")


async def _run_mcp_session(tmp_path: Path) -> None:
    params = StdioServerParameters(
        command=sys.executable,
        cwd=str(REPO_ROOT),
        args=["-B", "-m", "aifw", "mcp"],
        env={"PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1", "PYTHONPATH": str(REPO_ROOT)},
    )
    async with stdio_client(params) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()

            # 1. Tool discovery
            tools = {t.name for t in (await session.list_tools()).tools}
            assert {
                "probe_toolchains",
                "extract_hardware_contract",
                "generate_firmware",
                "audit_pin_contract",
                "validate_firmware",
                "run_board_pipeline",
            }.issubset(tools)

            # 2. Honest dynamic toolchain probe
            tc_resp = await session.call_tool("probe_toolchains", {})
            assert not tc_resp.is_error
            tc = tc_resp.structured_content["toolchains"]
            assert tc["gcc"]["status"] == "installed"
            for tool_name in (
                "arm-none-eabi-gcc",
                "aarch64-none-elf-gcc",
                "dtc",
                "qemu-system-arm",
                "qemu-system-aarch64",
            ):
                expected_status = "installed" if shutil.which(tool_name) else "not_installed"
                assert tc[tool_name]["status"] == expected_status

            # 3. Full end-to-end RPi5 pipeline over stdio MCP
            out_dir = tmp_path / "mcp_rpi5"
            pipe_resp = await session.call_tool(
                "run_board_pipeline",
                {
                    "design_path": str(RPI5_DESIGN),
                    "schematic_path": str(RPI5_SCHEMATIC),
                    "output_dir": str(out_dir),
                },
            )
            assert not pipe_resp.is_error, pipe_resp.content
            pipe = pipe_resp.structured_content
            assert pipe["overall_pass"] is True
            assert pipe["static_drc_errors"] == 0
            assert pipe["static_audit_violations"] == 0
            assert pipe["vhil_summary"]["passed_scenarios"] == 8
            assert pipe["vhil_summary"]["total_scenarios"] == 8
            if shutil.which("aarch64-none-elf-gcc"):
                assert pipe["target_cross_build"]["status"] == "ok"
                assert pipe["target_cross_build"]["compiled"] is True
            else:
                assert pipe["target_cross_build"]["status"] == "not_installed"
                assert pipe["target_cross_build"]["compiled"] is False

            # 4. Negative tamper interception via stdio MCP
            hdr_path = out_dir / "firmware" / "include" / "board_contract.h"
            hdr = hdr_path.read_text(encoding="utf-8")
            hdr_path.write_text(
                re.sub(r"(#define\s+BOARD_PIN_PG_3V3\s+)212U", r"\g<1>213U", hdr, count=1),
                encoding="utf-8",
            )
            aud_resp = await session.call_tool(
                "audit_pin_contract",
                {
                    "contract_path": str(out_dir / "hardware_contract.json"),
                    "firmware_dir": str(out_dir / "firmware"),
                },
            )
            assert not aud_resp.is_error
            aud = aud_resp.structured_content
            assert aud["ok"] is False
            assert any(v["code"] == "tampered_pin_number" for v in aud["violations"])


def test_mcp_stdio_end_to_end_and_tamper_rejection(tmp_path: Path) -> None:
    asyncio.run(_run_mcp_session(tmp_path))
