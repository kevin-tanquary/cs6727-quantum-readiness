#!/usr/bin/env python3

import os
import sys
import pyghidra

def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} <binary>", file=sys.stderr)
        return 2

    binary = sys.argv[1]
    if not os.path.isfile(binary):
        print(f"error: no such file: {binary}", file=sys.stderr)
        return 2

    if "GHIDRA_INSTALL_DIR" not in os.environ:
        print("error: GHIDRA_INSTALL_DIR is not set.\n export GHIDRA_INSTALL_DIR=~/cs6727/<ghidra_release_dir>", file=sys.stderr)
        return 2

    pyghidra.start()

    from ghidra.app.decompiler import DecompInterface
    from ghidra.util.task import ConsoleTaskMonitor

    with pyghidra.open_program(binary) as flat:
        program = flat.getCurrentProgram()

        decomp = DecompInterface()
        decomp.openProgram(program)
        monitor = ConsoleTaskMonitor()

        found = False

        try:
            for func in program.getFunctionManager().getFunctions(True):
                if func.getName() != "main":
                    continue
                found = True
                result = decomp.decompileFunction(func, 60, monitor)
                if result.decompileCompleted():
                    print(result.getDecompiledFunction().getC())
                else:
                    print(f"decompilation failed: {result.getErrorMessage()}", file=sys.stderr)
                    return 1
        finally:
            decomp.dispose()

        if not found:
            print("no function named 'main' found")

    return 0

if __name__ == "__main__":
    sys.exit(main())
