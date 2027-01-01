"""Execute this project's FAP read_sod() on an emulated ARM Cortex-M4.
The transport is a fixed ICAO test transcript. No NFC or document input.
"""
import hashlib
from struct import pack, unpack

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_MODE_MCLASS, UC_HOOK_CODE
from unicorn.arm_const import (UC_CPU_ARM_CORTEX_M4, UC_ARM_REG_SP, UC_ARM_REG_LR,
                               UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
from test_app import ENTROPY, ROOT, envelope, transcript, check, INCIDENT, MISS, DISCOVERY, ATQB, ATTRIB

HOOK, DONE, RAM = 0x30000, 0x31000, 0x40000
REGS = [UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3]


def run(pairs, expected, expected_result=None, type_b=False):
    cpu = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
    cpu.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M4)
    cpu.mem_map(0x10000, 0x40000)
    calls = ["exchange", "memset", "memcpy", "memcmp"]
    cpu.mem_write(HOOK, b"\x70\x47" * len(calls))  # bx lr
    with (ROOT / "app/dist/passport_check.fap").open("rb") as f:
        elf = ELFFile(f)
        symbols = elf.get_section_by_name(".symtab")
        bases = {elf.get_section_index(s): base for s, base in
                 [(".text", 0x10000), (".rodata", 0x20000)]}
        for index, base in bases.items():
            section = elf.get_section(index)
            cpu.mem_write(base, section.data())
            for rel in elf.get_section_by_name(".rel" + section.name).iter_relocations():
                assert rel["r_info_type"] == 2  # R_ARM_ABS32
                symbol = symbols.get_symbol(rel["r_info_sym"])
                addr = base + rel["r_offset"]
                addend = unpack("<I", cpu.mem_read(addr, 4))[0]
                if symbol["st_shndx"] in bases:
                    offset = bases[symbol["st_shndx"]] + symbol["st_value"]
                elif symbol.name in calls:
                    offset = HOOK + 2*calls.index(symbol.name) + 1
                else:
                    continue  # No GUI/firmware calls in this code path
                cpu.mem_write(addr, pack("<I", offset+addend))
        entry = symbols.get_symbol_by_name("read_sod")[0]
        start = bases[entry["st_shndx"]] + entry["st_value"]
        entry = symbols.get_symbol_by_name("check_document")[0]
        classify = bases[entry["st_shndx"]] + entry["st_value"]
        entry = symbols.get_symbol_by_name("b_activate")[0]
        activate = bases[entry["st_shndx"]] + entry["st_value"]
        entry = symbols.get_symbol_by_name("b_exchange")[0]
        exchange = bases[entry["st_shndx"]] + entry["st_value"]

    frame = 0

    def intercept(cpu, addr, _size, _ctx):
        nonlocal frame
        a, b, n, rx = [cpu.reg_read(reg) for reg in REGS]
        call = calls[(addr-HOOK)//2]
        if call == "memset":
            cpu.mem_write(a, bytes([b & 255])*n)
        elif call == "memcpy":
            cpu.mem_write(a, bytes(cpu.mem_read(b, n)))
        elif call == "memcmp":
            cpu.reg_write(REGS[0], int(cpu.mem_read(a, n) != cpu.mem_read(b, n)))
        else:
            tx, reply = pairs[frame]
            assert cpu.mem_read(b, n) == tx, f"Unexpected command at frame {frame}"
            frame += 1
            cpu.mem_write(rx, reply)
            cpu.reg_write(REGS[0], len(reply))

    cpu.hook_add(UC_HOOK_CODE, intercept, begin=HOOK, end=HOOK + 2*len(calls)-1)
    stack, data, length = RAM + 0xff80, RAM + 0x200, RAM + 0x80
    cpu.mem_write(RAM, b"L898902C<690806940623")
    cpu.mem_write(RAM + 32, ENTROPY)
    context, transport = 0, HOOK+1
    if type_b:
        # Replay the same BAC transcript through the packaged Type B transport.
        # Correct CID 0, nonzero MBLI. Radio stub operates after CRC removal.
        context, transport = RAM + 0x180, exchange
        pairs = [(DISCOVERY, ATQB), (ATTRIB, b"\x10")] + [
            (bytes([2+i%2])+tx, bytes([2+i%2])+rx) for i, (tx, rx) in enumerate(pairs)]
        for reg, value in zip(REGS, [context, HOOK+1, 0, 1]):
            cpu.reg_write(reg, value)
        cpu.reg_write(UC_ARM_REG_SP, stack)
        cpu.reg_write(UC_ARM_REG_LR, DONE+1)
        cpu.emu_start(activate, DONE, count=100000)
        assert frame == 2 and cpu.reg_read(REGS[0]) == 5
    for reg, value in zip(REGS, [RAM, RAM+32, transport, 0]):
        cpu.reg_write(reg, value)
    cpu.mem_write(stack, pack("<IIII", context, data, length, RAM+0x90))
    cpu.reg_write(UC_ARM_REG_SP, stack)
    cpu.reg_write(UC_ARM_REG_LR, DONE+1)
    cpu.emu_start(start, DONE, count=10000000)
    assert frame == len(pairs) and cpu.reg_read(REGS[0]) == expected
    size = unpack("<I", cpu.mem_read(length, 4))[0]
    output = bytes(cpu.mem_read(data, size))
    if expected_result is not None:
        result = RAM + 0x100
        for reg, value in zip(REGS, [data, size, 0, result]):
            cpu.reg_write(reg, value)
        cpu.reg_write(UC_ARM_REG_LR, DONE+1)
        cpu.emu_start(classify, DONE, count=10000000)
        encoded = bytes(cpu.mem_read(result, 88))
        assert encoded[0] == expected_result
        assert bytes(check(output, False).digest) in encoded
    return output


if __name__ == "__main__":
    data = envelope()
    assert run(transcript(data), 0, INCIDENT) == data
    assert run(transcript(data), 0, INCIDENT, type_b=True) == data
    print("Type B ATTRIB 10, BAC and protected SOD read passed on ARM")
    # Optional public gmrtd TestNewSod CN example.
    fixture = ROOT / ".work/public-test.sod"
    if fixture.exists():
        cn = fixture.read_bytes()
        assert hashlib.sha256(cn).hexdigest() == "3d921173150470dbc9544d2e806726a56f7ea9dc4f55118db8d5e4e308c902b9"
        assert run(transcript(cn), 0, MISS) == cn
        assert run(transcript(cn), 0, MISS, type_b=True) == cn
        print("CN id-data fixture passed protected read and signer selection on ARM")
    denied = transcript(data)[:3]
    denied[-1] = denied[-1][0], b"\x63\x00"
    assert run(denied, 3) == b""
    print("Cortex-M4 FAP passed ICAO BAC, protected SOD read, and rejection tests")
