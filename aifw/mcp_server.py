"""Model Context Protocol (MCP) stdio server for AI-FW.

Peer-composable with AI-EDA (https://github.com/NoOneAhead/AI-EDA) and
AI-MCAD (https://github.com/NoOneAhead/AI-MCAD) via the mcp 2.x MCPServer API.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from . import codegen, contract as contract_mod, validator

app = MCPServer(
    "AI-FW",
    instructions=(
        "AI-FW 是合约锁死的嵌入式固件生成、真实交叉编译与虚拟硬件在环（VHIL/QEMU SIL）验证服务，"
        "与 AI-EDA 及 AI-MCAD 平级协同。"
        "所有引脚、时钟、电源轨与外设地址均源自 AI-EDA design.json + schematic.json 经 SHA256 锁定的硬件真值合约。"
        "禁止业务代码手写裸引脚号；缺失交叉编译器或 QEMU 时须诚实报告 not_installed，不得伪造目标架构二进制。"
    ),
    log_level="WARNING",
)

READ = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)
WRITE = ToolAnnotations(
    readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False
)


@app.tool(annotations=READ, structured_output=True)
def probe_toolchains() -> dict[str, Any]:
    """探测本机宿主编译链与交叉编译/仿真工具状态，缺失工具诚实标记为 not_installed。"""
    return {
        "schema": "ToolchainProbe/1",
        "toolchains": validator.probe_toolchains(),
    }


@app.tool(annotations=WRITE, structured_output=True)
def extract_hardware_contract(
    design_path: str,
    schematic_path: str = "",
    mcu_ref: str = "",
    output_path: str = "",
    brief: bool = True,
) -> dict[str, Any]:
    """从 AI-EDA 的 design.json (+ 可选 schematic.json) 提取带 SHA256 哈希锁的硬件真值合约，并执行静态引脚冲突与悬空外设检查。默认返回简报，brief=false 返回完整合约。"""
    try:
        c = contract_mod.extract_contract(
            design_path=design_path,
            schematic_path=schematic_path or None,
            mcu_ref=mcu_ref or None,
            output_path=output_path or None,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    if brief:
        out = contract_mod.summarize_contract(c)
        if output_path:
            out["output_path"] = str(Path(output_path).resolve())
        return out
    return c


@app.tool(annotations=WRITE, structured_output=True)
def generate_firmware(
    contract_path: str,
    output_dir: str,
) -> dict[str, Any]:
    """根据已通过静态检查且 SHA256 校验合法的 hardware_contract.json 生成 board_contract.h、.dts、C11 板级固件与 VHIL 测试台。若合约有阻塞错误或哈希被篡改则拒绝生成。"""
    try:
        return codegen.generate_firmware(contract_path, output_dir)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        raise ToolError(str(exc)) from exc


@app.tool(annotations=READ, structured_output=True)
def audit_pin_contract(
    contract_path: str,
    firmware_dir: str,
) -> dict[str, Any]:
    """只读静态审查：扫描固件目录下全部 .c/.h/.dts，拦截任何硬编码幻觉引脚、被篡改引脚号或过期/不匹配的合约 SHA256 哈希。"""
    try:
        return validator.audit_firmware(contract_path, firmware_dir)
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        raise ToolError(str(exc)) from exc


@app.tool(annotations=WRITE, structured_output=True)
def validate_firmware(
    contract_path: str,
    firmware_dir: str,
    report_path: str = "",
    obj_dir: str = "",
    run_vhil: bool = True,
    brief: bool = False,
) -> dict[str, Any]:
    """执行端到端固件验证闭环：静态引脚/哈希审查 -> gcc -std=c11 -ffreestanding -Wall -Wextra -Werror -O2 真实编译 -> size/objdump 真实 Flash/RAM 统计 -> 虚拟硬件在环（VHIL）闭环故障注入测试。"""
    try:
        report = validator.validate_firmware(
            contract_path=contract_path,
            firmware_dir=firmware_dir,
            report_path=report_path or None,
            obj_dir=obj_dir or None,
            run_vhil=run_vhil,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    if brief:
        return {
            "schema": report["schema"],
            "board_name": report["board_name"],
            "contract_sha256": report["contract_sha256"],
            "overall_pass": report["overall_pass"],
            "blocked_by_static_audit": report["blocked_by_static_audit"],
            "static_violations": report["static_audit"]["violation_count"],
            "freestanding_totals": report["build"].get("freestanding_totals"),
            "target_cross_build": report["build"].get("target_cross_build"),
            "vhil_passed": f"{report['vhil'].get('passed_scenarios', 0)}/{report['vhil'].get('total_scenarios', 0)}",
            "report_path": str(Path(report_path).resolve()) if report_path else None,
        }
    return report


@app.tool(annotations=WRITE, structured_output=True)
def run_board_pipeline(
    design_path: str,
    output_dir: str,
    schematic_path: str = "",
    mcu_ref: str = "",
) -> dict[str, Any]:
    """一键跑通完整 AI-EDA -> AI-FW 端到端闭环：提取硬件真值合约 -> 生成合约锁死固件与 DTS -> 静态审查 -> 真实编译与 size/objdump -> VHIL 闭环测试并落盘 validation_report.json。"""
    out_root = Path(output_dir).resolve()
    out_root.mkdir(parents=True, exist_ok=True)
    contract_file = out_root / "hardware_contract.json"
    fw_dir = out_root / "firmware"
    obj_dir = out_root / "obj"
    report_file = out_root / "validation_report.json"

    try:
        c = contract_mod.extract_contract(
            design_path=design_path,
            schematic_path=schematic_path or None,
            mcu_ref=mcu_ref or None,
            output_path=contract_file,
        )
        if not c["static_checks"]["ok"]:
            return {
                "overall_pass": False,
                "stage_failed": "extract_hardware_contract",
                "contract_path": str(contract_file),
                "static_checks": c["static_checks"],
            }
        manifest = codegen.generate_firmware(c, fw_dir)
        report = validator.validate_firmware(
            contract_path=contract_file,
            firmware_dir=fw_dir,
            report_path=report_file,
            obj_dir=obj_dir,
            run_vhil=True,
        )
    except (FileNotFoundError, ValueError, json.JSONDecodeError, OSError) as exc:
        raise ToolError(str(exc)) from exc

    return {
        "overall_pass": report["overall_pass"],
        "board_name": c["board_name"],
        "mcu": f"{c['mcu']['ref']} ({c['mcu']['mpn']})",
        "contract_sha256": c["contract_sha256"],
        "artifacts": {
            "contract": str(contract_file),
            "firmware_dir": str(fw_dir),
            "dts": str(fw_dir / manifest["dts_file"]),
            "obj_dir": str(obj_dir),
            "validation_report": str(report_file),
        },
        "static_drc_errors": c["static_checks"]["error_count"],
        "static_audit_violations": report["static_audit"]["violation_count"],
        "freestanding_totals": report["build"].get("freestanding_totals"),
        "target_cross_build": report["build"].get("target_cross_build"),
        "vhil_summary": {
            "ok": report["vhil"].get("ok"),
            "passed_scenarios": report["vhil"].get("passed_scenarios"),
            "total_scenarios": report["vhil"].get("total_scenarios"),
        },
    }


def run() -> None:
    app.run(transport="stdio")


def main() -> None:
    parser = argparse.ArgumentParser(description="AI-FW stdio MCP server")
    parser.parse_args()
    run()


if __name__ == "__main__":
    main()
