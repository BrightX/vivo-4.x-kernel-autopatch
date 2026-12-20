"""P5/P6 guard: locate the inline XOR "system" name check by semantics.

``rule_exec_guard.inline_system_checks`` matches one GCC codegen layout byte
for byte (registers included) and deliberately rejects every other layout.
Firmware compiled with a different register allocation or instruction order
has the very same loop but is not recognised, so P5/P6 are reported as
unsupported even though the guard is present.

This module finds that loop from what the instructions *mean*. Registers, the
table address, the loop extent and the exit branches all come from the input
and from the existing data flow; nothing about a specific firmware is
hard-coded. Every property the byte-template path proves is proved here too:

* ``CMP xN,#0`` + ``CCMP wM,#6,#0,NE`` + ``B.NE``: the pointer is a 64-bit load
  and the length a 32-bit load of the *same* object (``d_name`` / ``d_len`` of
  one dentry); ``xN`` is not written inside the loop;
* an address-contiguous loop whose last instruction is ``B.EQ``/``B.NE`` on a
  byte compare and jumps back to the loop's first instruction, holding
  exactly: one ``LDRB [xN, xI]`` (a name byte), one ``LDRB [xB, #1]`` with
  ``xB == T + xI`` (an encoded table byte, ``T`` loop-invariant), one ``EOR``
  keyed by ``index + 0xA5``, one ``CMP wI,#5`` and one ``MOV wC, wI``;
* ``T`` lies outside executable code and ``T[1..6] ^ 0xA5..0xAA`` is
  ``b"system"``;
* the index is constant 0 where the loop is entered;
* right after the loop: ``CMP wC,#5`` and a conditional branch whose taken
  edge is the length check's failure target and whose fall-through cannot be
  reached from failure.
"""

from capstone import CS_OP_MEM
from capstone.arm64 import ARM64_CC_NE

from aarch64 import conditional, isimm, isreg, reg, register_name, target
from dataflow import C, load, number, split_addr
from errors import Unsupported

NAME = b"system"
KEY_BASE = 0xA5
LAST_INDEX = len(NAME) - 1
MAX_LOOP = 64  # instructions; the real loop is about a dozen


def _num(instruction, operand):
    """Numeric register of an operand, or None for SP/ZR."""
    name = reg(instruction, operand)
    return name if isinstance(name, int) else None


def _writes(instruction, register):
    return any(register_name(instruction.reg_name(r)) == register for r in instruction.regs_access()[1])


def _length_checks(flow, values):
    """Yield (cmp, branch, name_value, name_register) for each length check.

    ``CMP xN,#0`` null-tests the name pointer and ``CCMP wM,#6,#0,NE`` then
    requires the length to be 6, so ``B.NE`` is taken when the name is missing
    or not six characters long.
    """
    for branch, bne in flow.instructions.items():
        if bne.mnemonic != "b.ne":
            continue
        ccmp_addr, cmp_addr = branch - 4, branch - 8
        if ccmp_addr not in flow.instructions or cmp_addr not in flow.instructions:
            continue
        ccmp, cmp = flow.instructions[ccmp_addr], flow.instructions[cmp_addr]
        if (
            cmp.mnemonic != "cmp"
            or len(cmp.operands) != 2
            or not isreg(cmp.operands[0])
            or not cmp.reg_name(cmp.operands[0].reg).startswith("x")
            or not isimm(cmp.operands[1])
            or cmp.operands[1].imm != 0
        ):
            continue
        # capstone gives CCMP as (register, immediate, nzcv); cc is separate.
        if (
            ccmp.mnemonic != "ccmp"
            or ccmp.cc != ARM64_CC_NE
            or len(ccmp.operands) != 3
            or not isreg(ccmp.operands[0])
            or not ccmp.reg_name(ccmp.operands[0].reg).startswith("w")
            or not isimm(ccmp.operands[1])
            or ccmp.operands[1].imm != len(NAME)
            or not isimm(ccmp.operands[2])
            or ccmp.operands[2].imm != 0
        ):
            continue
        name_register = _num(cmp, cmp.operands[0])
        name = values.at(cmp_addr, name_register)
        size = values.at(ccmp_addr, _num(ccmp, ccmp.operands[0]))
        if not (load(name, 64) and load(size, 32)):
            continue
        if split_addr(name[2])[0] != split_addr(size[2])[0]:
            continue
        yield cmp_addr, branch, name, name_register


def _loop(flow, back, head):
    """Instructions of the codegen loop spanning ``head..back``.

    GCC emits this byte-compare loop as one address-contiguous block: the
    back edge at ``back`` jumps to ``head``, every instruction in between is
    in the CFG, and no instruction leaves the block backwards. (A classic
    natural-loop walk does not apply: the byte compare is reached only on
    the equal path, so ``head`` need not dominate ``back``.)
    """
    if head >= back or head not in flow.instructions:
        return None
    members = set(range(head, back + 1, 4))
    if len(members) > MAX_LOOP or not all(pc in flow.instructions for pc in members):
        return None
    if any(s < head for pc in members for s in flow.graph.successors(pc)):
        return None
    return members


def _index_register(flow, members):
    """The register compared against LAST_INDEX exactly once in the loop."""
    tests = {}
    for pc in sorted(members):
        ins = flow.instructions[pc]
        if (
            ins.mnemonic == "cmp"
            and len(ins.operands) == 2
            and isreg(ins.operands[0])
            and ins.reg_name(ins.operands[0].reg).startswith("w")
            and isimm(ins.operands[1])
            and ins.operands[1].imm == LAST_INDEX
        ):
            tests[pc] = _num(ins, ins.operands[0])
    if len(set(tests.values())) != 1 or len(tests) != 1:
        return None
    return next(iter(tests.values()))


def _xor_key(flow, values, members, index_register):
    """The single ``EOR`` in the loop keyed by ``index + KEY_BASE``.

    Inside the loop the index is a phi node, so the key appears as
    ``add(join(I), KEY_BASE)``. Returns its address.
    """
    hits = []
    for pc in sorted(members):
        ins = flow.instructions[pc]
        if ins.mnemonic != "eor" or len(ins.operands) != 3 or not all(isreg(o) for o in ins.operands):
            continue
        for operand in ins.operands[1:]:
            value = values.at(pc, _num(ins, operand))
            if (
                value
                and value[0] == "add"
                and number(value[2]) == KEY_BASE
                and value[1]
                and value[1][0] == "join"
                and value[1][2] == index_register
            ):
                hits.append(pc)
                break
    return hits


def _byte_loads(flow, values, members, index_register, name_register):
    """Classify the loop's two byte loads.

    Returns (name_load, table_load, table). The name byte is ``LDRB [xN, xI]``.
    The table byte is ``LDRB [xB, #1]`` where a preceding ``ADD`` made
    ``xB == T + xI`` with loop-invariant ``T``, i.e. the data flow gives the
    base as ``add(join(I), T + 1)`` and the load adds the final byte.
    """
    loads = [pc for pc in sorted(members) if flow.instructions[pc].mnemonic == "ldrb"]
    if len(loads) != 2:
        return None
    names, tables = [], []
    for pc in loads:
        ins = flow.instructions[pc]
        if len(ins.operands) != 2 or ins.operands[1].type != CS_OP_MEM:
            return None
        mem = ins.operands[1].mem
        base = register_name(ins.reg_name(mem.base))
        if not isinstance(base, int):
            return None
        index = register_name(ins.reg_name(mem.index)) if mem.index else None
        if index == index_register and mem.disp == 0:
            if base == name_register:
                names.append(pc)
            continue
        if index is not None or mem.disp != 1:
            return None
        value = values.at(pc, base)
        if (
            value
            and value[0] == "add"
            and value[1]
            and value[1][0] == "join"
            and value[1][2] == index_register
            and number(value[2]) is not None
        ):
            tables.append((pc, number(value[2]) - 1))
    if len(names) != 1 or len(tables) != 1:
        return None
    return names[0], tables[0][0], tables[0][1]


def _match_count_register(flow, members, index_register):
    """The register that captures the index each iteration (``MOV wC, wI``)."""
    found = set()
    for pc in sorted(members):
        ins = flow.instructions[pc]
        if ins.mnemonic == "mov" and len(ins.operands) == 2 and all(isreg(o) for o in ins.operands):
            if _num(ins, ins.operands[1]) == index_register:
                found.add(_num(ins, ins.operands[0]))
    return found


def inline_system_checks_semantic(program, flow, values):
    """Find the inline XOR "system" check by semantics.

    Returns ``(name, branch, success, checks, evidence)`` tuples in the
    argument order of ``rule_exec_guard.PathCheck``, which the caller
    constructs (this module must not import ``rule_exec_guard``, which
    imports this one).
    """
    found = []
    for cmp_addr, branch, name, name_register in _length_checks(flow, values):
        failure = target(flow.instructions[branch])
        entry = branch + 4
        if failure not in flow.instructions or entry not in flow.instructions:
            continue
        for back, back_ins in flow.instructions.items():
            # Back edge: a byte compare right before a conditional branch
            # jumping to the first instruction of a block after the length
            # check.
            if back_ins.mnemonic not in ("b.eq", "b.ne") or not flow.dominates(branch, back):
                continue
            compare = flow.instructions.get(back - 4)
            if (
                compare is None
                or compare.mnemonic != "cmp"
                or len(compare.operands) != 2
                or not all(isreg(o) for o in compare.operands)
                or compare.reg_name(compare.operands[0].reg).startswith("x")
            ):
                continue
            head = target(back_ins)
            if head is None or not entry <= head < back:
                continue
            members = _loop(flow, back, head)
            if members is None or compare.address not in members:
                continue
            if any(_writes(flow.instructions[pc], name_register) for pc in members):
                continue
            index_register = _index_register(flow, members)
            if index_register is None:
                continue
            # The index is constant zero on every edge entering the loop from
            # outside it (the loop head itself is a phi node, so look at the
            # predecessors that are not loop members).
            outside = {p for pc in members for p in flow.graph.predecessors(pc) if p not in members}
            if not outside or not all(values.at(p, index_register) == C(0) for p in outside):
                continue
            if len(_xor_key(flow, values, members, index_register)) != 1:
                continue
            loads = _byte_loads(flow, values, members, index_register, name_register)
            if loads is None:
                continue
            name_load, table_load, table = loads
            counts = _match_count_register(flow, members, index_register)
            if len(counts) != 1:
                continue
            count_register = next(iter(counts))
            # Exit: CMP wC,#5 then a conditional branch out of the loop.
            exit_cmp = back + 4
            exit_branch = back + 8
            if exit_branch not in flow.instructions:
                continue
            first, second = flow.instructions[exit_cmp], flow.instructions[exit_branch]
            success = exit_branch + 4
            if not (
                first.mnemonic == "cmp"
                and len(first.operands) == 2
                and _num(first, first.operands[0]) == count_register
                and isimm(first.operands[1])
                and first.operands[1].imm == LAST_INDEX
                and conditional(second)
                and target(second) == failure
                and success in flow.instructions
                and not flow.reaches(failure, success)
            ):
                continue
            if any(start <= table + 1 < stop for start, stop in program.ranges):
                continue
            try:
                encoded = program.read(table + 1, len(NAME))
            except Unsupported:
                continue
            keys = list(range(KEY_BASE, KEY_BASE + len(NAME)))
            if bytes(byte ^ key for byte, key in zip(encoded, keys)) != NAME:
                continue
            found.append(
                (
                    name,
                    branch,
                    success,
                    [branch, exit_branch],
                    dict(
                        kind="inline-xor-semantic",
                        length_check=hex(cmp_addr),
                        length_branch=hex(branch),
                        loop_head=hex(head),
                        loop_instructions=len(members),
                        name_register=f"x{name_register}",
                        index_register=f"w{index_register}",
                        count_register=f"w{count_register}",
                        name_load=hex(name_load),
                        table_load=hex(table_load),
                        eor=hex(_xor_key(flow, values, members, index_register)[0]),
                        byte_compare=hex(compare.address),
                        compare_branch=hex(back),
                        exit_branch=hex(exit_branch),
                        encoded_address=hex(table + 1),
                        encoded_bytes=encoded.hex(),
                        inferred_keys=keys,
                        success=hex(success),
                        failure=hex(failure),
                    ),
                )
            )
    return found
