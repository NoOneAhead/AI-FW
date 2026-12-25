"""CLI entrypoint for AI-FW (`python -m aifw <command>`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import codegen, contract as contract_mod, mcp_server, validator


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="aifw",
        description="AI-FW: Contract-locked embedded firmware generator & VHIL verifier",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_ext = sub.add_parser("extract", help="Extract hardware_contract.json from AI-EDA outputs")
    p_ext.add_argument("design", help="Path to AI-EDA design.json")
    p_ext.add_argument("--schematic", default="", help="Optional path to schematic.json")
    p_ext.add_argument("--mcu-ref", default="", help="Optional MCU reference designator override")
    p_ext.add_argument("-o", "--output", default="", help="Output hardware_contract.json path")

    p_gen = sub.add_parser("generate", help="Generate contract-locked firmware + DTS")
    p_gen.add_argument("contract", help="Path to hardware_contract.json")
    p_gen.add_argument("-o", "--output-dir", required=True, help="Output firmware directory")

    p_aud = sub.add_parser("audit", help="Static pin-contract & SHA256 hash audit")
    p_aud.add_argument("contract", help="Path to hardware_contract.json")
    p_aud.add_argument("firmware_dir", help="Path to firmware directory")

    p_val = sub.add_parser("validate", help="Full audit + gcc/size/objdump + VHIL validation")
    p_val.add_argument("contract", help="Path to hardware_contract.json")
    p_val.add_argument("firmware_dir", help="Path to firmware directory")
    p_val.add_argument("-o", "--report", default="", help="Output validation_report.json path")
    p_val.add_argument("--obj-dir", default="", help="Build object output directory")
    p_val.add_argument("--no-vhil", action="store_true", help="Skip VHIL execution")

    p_run = sub.add_parser("run", help="Run full end-to-end pipeline from design.json to VHIL report")
    p_run.add_argument("design", help="Path to AI-EDA design.json")
    p_run.add_argument("-o", "--output-dir", required=True, help="Pipeline output directory")
    p_run.add_argument("--schematic", default="", help="Optional path to schematic.json")
    p_run.add_argument("--mcu-ref", default="", help="Optional MCU refdes override")

    sub.add_parser("toolchains", help="Probe host and cross toolchains")
    sub.add_parser("mcp", help="Run standard stdio MCP server")

    args = parser.parse_args(argv)

    if args.cmd == "mcp":
        mcp_server.run()
        return 0

    if args.cmd == "toolchains":
        print(json.dumps(validator.probe_toolchains(), indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "extract":
        c = contract_mod.extract_contract(
            args.design,
            schematic_path=args.schematic or None,
            mcu_ref=args.mcu_ref or None,
            output_path=args.output or None,
        )
        print(json.dumps(contract_mod.summarize_contract(c), indent=2, ensure_ascii=False))
        return 0 if c["static_checks"]["ok"] else 1

    if args.cmd == "generate":
        m = codegen.generate_firmware(args.contract, args.output_dir)
        print(json.dumps(m, indent=2, ensure_ascii=False))
        return 0

    if args.cmd == "audit":
        res = validator.audit_firmware(args.contract, args.firmware_dir)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["ok"] else 1

    if args.cmd == "validate":
        rep = validator.validate_firmware(
            args.contract,
            args.firmware_dir,
            report_path=args.report or None,
            obj_dir=args.obj_dir or None,
            run_vhil=not args.no_vhil,
        )
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep["overall_pass"] else 1

    if args.cmd == "run":
        out_root = Path(args.output_dir).resolve()
        out_root.mkdir(parents=True, exist_ok=True)
        cfile = out_root / "hardware_contract.json"
        fw_dir = out_root / "firmware"
        obj_dir = out_root / "obj"
        rfile = out_root / "validation_report.json"

        c = contract_mod.extract_contract(
            args.design,
            schematic_path=args.schematic or None,
            mcu_ref=args.mcu_ref or None,
            output_path=cfile,
        )
        if not c["static_checks"]["ok"]:
            print(json.dumps(c["static_checks"], indent=2, ensure_ascii=False))
            return 1
        codegen.generate_firmware(c, fw_dir)
        rep = validator.validate_firmware(cfile, fw_dir, report_path=rfile, obj_dir=obj_dir)
        print(json.dumps(rep, indent=2, ensure_ascii=False))
        return 0 if rep["overall_pass"] else 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
