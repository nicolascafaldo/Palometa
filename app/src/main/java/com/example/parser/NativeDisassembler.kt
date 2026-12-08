package com.example.parser

import com.example.model.ElfAnalysis
import com.example.model.ElfSymbolInfo
import com.example.model.NativeFunctionDecompilation
import com.example.model.NativeInstruction
import java.util.Locale

/**
 * On-device native ELF disassembler (AArch64/ARM64 + ARM32/generic fallback)
 * and Ghidra-style Pseudo-C lifter for exported / JNI functions.
 */
object NativeDisassembler {

    fun decompileFunction(
        elf: ElfAnalysis,
        symbol: ElfSymbolInfo,
        codeBytes: ByteArray
    ): NativeFunctionDecompilation {
        val symByAddr = elf.dynamicSymbols
            .filter { it.vaddr > 0L }
            .associateBy { it.vaddr }

        val isArm64 = elf.ghidraLanguageId.startsWith("AARCH64")
        val instructions = if (isArm64) {
            disassembleArm64(codeBytes, symbol.vaddr, symByAddr)
        } else {
            disassembleGenericWords(codeBytes, symbol.vaddr, elf.machineName)
        }

        val pseudoC = if (isArm64) {
            liftArm64ToPseudoC(symbol, instructions)
        } else {
            buildGenericPseudoC(elf, symbol, instructions)
        }

        return NativeFunctionDecompilation(
            symbolName = symbol.name,
            architecture = "${elf.machineName} (${elf.ghidraLanguageId})",
            startAddressHex = symbol.valueHex,
            byteCount = codeBytes.size,
            pseudoC = pseudoC,
            instructions = instructions
        )
    }

    fun disassembleArm64(
        bytes: ByteArray,
        startVaddr: Long,
        symbolTable: Map<Long, ElfSymbolInfo> = emptyMap(),
        maxInstructions: Int = 256
    ): List<NativeInstruction> {
        val result = ArrayList<NativeInstruction>(minOf(bytes.size / 4, maxInstructions))
        var offset = 0
        var count = 0

        while (offset + 4 <= bytes.size && count < maxInstructions) {
            val b0 = bytes[offset].toInt() and 0xFF
            val b1 = bytes[offset + 1].toInt() and 0xFF
            val b2 = bytes[offset + 2].toInt() and 0xFF
            val b3 = bytes[offset + 3].toInt() and 0xFF
            val word = (b3 shl 24) or (b2 shl 16) or (b1 shl 8) or b0
            val pc = startVaddr + offset

            val decoded = decodeArm64Word(word, pc, symbolTable)
            result.add(
                NativeInstruction(
                    addressHex = String.format(Locale.US, "0x%08X", pc),
                    rawHex = String.format(Locale.US, "%02X %02X %02X %02X", b0, b1, b2, b3),
                    mnemonic = decoded.mnemonic,
                    operands = decoded.operands,
                    comment = decoded.comment
                )
            )
            offset += 4
            count++

            // Stop shortly after function return if we hit padding/null words
            if (decoded.mnemonic == "ret" && offset + 4 <= bytes.size) {
                val nextZero = bytes[offset].toInt() == 0 && bytes[offset + 1].toInt() == 0 &&
                    bytes[offset + 2].toInt() == 0 && bytes[offset + 3].toInt() == 0
                if (nextZero) break
            }
        }
        return result
    }

    private data class DecodedArm64(
        val mnemonic: String,
        val operands: String,
        val comment: String = ""
    )

    private fun reg64(n: Int, spAllowed: Boolean = false): String = when {
        n == 31 && spAllowed -> "sp"
        n == 31 -> "xzr"
        n == 29 -> "x29"
        n == 30 -> "x30"
        else -> "x$n"
    }

    private fun reg32(n: Int, spAllowed: Boolean = false): String = when {
        n == 31 && spAllowed -> "wsp"
        n == 31 -> "wzr"
        else -> "w$n"
    }

    private fun regSized(n: Int, is64: Boolean, spAllowed: Boolean = false): String =
        if (is64) reg64(n, spAllowed) else reg32(n, spAllowed)

    private fun signExtend(value: Int, bits: Int): Long {
        val shift = 64 - bits
        return (value.toLong() shl shift) shr shift
    }

    private val condNames = arrayOf(
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    )

    private fun decodeArm64Word(
        w: Int,
        pc: Long,
        symTable: Map<Long, ElfSymbolInfo>
    ): DecodedArm64 {
        // Exact system / hint instructions
        when (w) {
            0xD503201F.toInt() -> return DecodedArm64("nop", "")
            0xD65F03C0.toInt() -> return DecodedArm64("ret", "", "return x0")
            0xD503233F.toInt() -> return DecodedArm64("paciasp", "", "pointer auth")
            0xD50323BF.toInt() -> return DecodedArm64("autiasp", "", "pointer auth")
            0xD503245F.toInt() -> return DecodedArm64("bti", "c", "branch target id")
            0xD503249F.toInt() -> return DecodedArm64("bti", "j", "branch target id")
            0xD50324DF.toInt() -> return DecodedArm64("bti", "jc", "branch target id")
        }

        // RET Xn
        if ((w and 0xFFFFFC1F.toInt()) == 0xD65F0000.toInt()) {
            val rn = (w ushr 5) and 0x1F
            return DecodedArm64("ret", if (rn == 30) "" else reg64(rn), "return")
        }

        // BLR / BR Xn
        if ((w and 0xFFFFFC1F.toInt()) == 0xD63F0000.toInt()) {
            val rn = (w ushr 5) and 0x1F
            return DecodedArm64("blr", reg64(rn), "indirect call")
        }
        if ((w and 0xFFFFFC1F.toInt()) == 0xD61F0000.toInt()) {
            val rn = (w ushr 5) and 0x1F
            return DecodedArm64("br", reg64(rn), "indirect branch")
        }

        // SVC #imm16
        if ((w and 0xFFE0001F.toInt()) == 0xD4000001.toInt()) {
            val imm16 = (w ushr 5) and 0xFFFF
            return DecodedArm64("svc", "#0x${imm16.toString(16)}", "syscall")
        }

        // Unconditional Branch B / BL imm26
        val opTop6 = (w ushr 26) and 0x3F
        if (opTop6 == 0b000101 || opTop6 == 0b100101) {
            val isLink = opTop6 == 0b100101
            val imm26 = signExtend(w and 0x03FFFFFF, 26) shl 2
            val target = pc + imm26
            val sym = symTable[target]?.name
            val hexTarget = String.format(Locale.US, "0x%X", target)
            return DecodedArm64(
                mnemonic = if (isLink) "bl" else "b",
                operands = sym ?: hexTarget,
                comment = if (sym != null) "-> $sym ($hexTarget)" else hexTarget
            )
        }

        // Conditional branch B.cond
        if ((w and 0xFF000010.toInt()) == 0x54000000) {
            val cond = condNames[w and 0xF]
            val imm19 = signExtend((w ushr 5) and 0x7FFFF, 19) shl 2
            val target = pc + imm19
            return DecodedArm64("b.$cond", String.format(Locale.US, "0x%X", target))
        }

        // CBZ / CBNZ
        if ((w and 0x7E000000) == 0x34000000) {
            val is64 = (w ushr 31) != 0
            val isNz = ((w ushr 24) and 1) != 0
            val rt = w and 0x1F
            val imm19 = signExtend((w ushr 5) and 0x7FFFF, 19) shl 2
            val target = pc + imm19
            return DecodedArm64(
                mnemonic = if (isNz) "cbnz" else "cbz",
                operands = "${regSized(rt, is64)}, ${String.format(Locale.US, "0x%X", target)}"
            )
        }

        // TBZ / TBNZ
        if ((w and 0x7E000000) == 0x36000000) {
            val b5 = (w ushr 31) and 1
            val b40 = (w ushr 19) and 0x1F
            val bit = (b5 shl 5) or b40
            val isNz = ((w ushr 24) and 1) != 0
            val rt = w and 0x1F
            val imm14 = signExtend((w ushr 5) and 0x3FFF, 14) shl 2
            val target = pc + imm14
            return DecodedArm64(
                mnemonic = if (isNz) "tbnz" else "tbz",
                operands = "${regSized(rt, b5 == 1)}, #$bit, ${String.format(Locale.US, "0x%X", target)}"
            )
        }

        // ADRP / ADR
        if ((w and 0x1F000000) == 0x10000000) {
            val isAdrp = (w ushr 31) != 0
            val rd = w and 0x1F
            val immlo = (w ushr 29) and 0x3
            val immhi = (w ushr 5) and 0x7FFFF
            val imm21 = signExtend((immhi shl 2) or immlo, 21)
            val target = if (isAdrp) ((pc and -4096L) + (imm21 shl 12)) else (pc + imm21)
            return DecodedArm64(
                mnemonic = if (isAdrp) "adrp" else "adr",
                operands = "${reg64(rd)}, ${String.format(Locale.US, "0x%X", target)}",
                comment = if (isAdrp) "page base" else "pc-rel addr"
            )
        }

        // MOVZ / MOVN / MOVK (Move wide immediate)
        if ((w and 0x1F800000) == 0x12800000) {
            val is64 = (w ushr 31) != 0
            val opc = (w ushr 29) and 0x3
            val hw = (w ushr 21) and 0x3
            val imm16 = (w ushr 5) and 0xFFFF
            val rd = w and 0x1F
            val shift = hw * 16
            val mnemonic = when (opc) {
                0 -> "movn"
                2 -> "movz"
                3 -> "movk"
                else -> "mov?"
            }
            val shiftStr = if (shift > 0) ", lsl #$shift" else ""
            return DecodedArm64(
                mnemonic = mnemonic,
                operands = "${regSized(rd, is64)}, #0x${imm16.toString(16)}$shiftStr"
            )
        }

        // ADD / ADDS / SUB / SUBS (immediate)
        if ((w and 0x1F000000) == 0x11000000) {
            val is64 = (w ushr 31) != 0
            val isSub = ((w ushr 30) and 1) != 0
            val setFlags = ((w ushr 29) and 1) != 0
            val sh = ((w ushr 22) and 1) != 0
            val imm12 = ((w ushr 10) and 0xFFF) shl (if (sh) 12 else 0)
            val rn = (w ushr 5) and 0x1F
            val rd = w and 0x1F

            if (setFlags && rd == 31) {
                val cmpMnem = if (isSub) "cmp" else "cmn"
                return DecodedArm64(cmpMnem, "${regSized(rn, is64, spAllowed = true)}, #0x${imm12.toString(16)}")
            }
            if (!isSub && !setFlags && imm12 == 0 && (rd == 31 || rn == 31)) {
                return DecodedArm64("mov", "${regSized(rd, is64, true)}, ${regSized(rn, is64, true)}")
            }
            val mnem = when {
                isSub && setFlags -> "subs"
                isSub -> "sub"
                setFlags -> "adds"
                else -> "add"
            }
            return DecodedArm64(
                mnem,
                "${regSized(rd, is64, !setFlags)}, ${regSized(rn, is64, true)}, #0x${imm12.toString(16)}"
            )
        }

        // Load/Store Pair (STP / LDP)
        if ((w and 0x3A000000) == 0x28000000) {
            val opc = (w ushr 30) and 0x3
            val isLoad = ((w ushr 22) and 1) != 0
            val mode = (w ushr 23) and 0x3 // 1=post, 2=signed-off, 3=pre
            val is64 = opc == 2
            val scale = if (is64) 8 else 4
            val imm7 = signExtend((w ushr 15) and 0x7F, 7) * scale
            val rt2 = (w ushr 10) and 0x1F
            val rn = (w ushr 5) and 0x1F
            val rt = w and 0x1F
            val mnem = if (isLoad) "ldp" else "stp"
            val r1 = regSized(rt, is64)
            val r2 = regSized(rt2, is64)
            val base = reg64(rn, spAllowed = true)
            val addr = when (mode) {
                1 -> "[$base], #$imm7"
                3 -> "[$base, #$imm7]!"
                else -> if (imm7 == 0L) "[$base]" else "[$base, #$imm7]"
            }
            return DecodedArm64(mnem, "$r1, $r2, $addr")
        }

        // Load/Store Unsigned Immediate (LDR / STR / LDRB / STRB / LDRH / STRH)
        if ((w and 0x3B000000) == 0x39000000) {
            val size = (w ushr 30) and 0x3
            val opc = (w ushr 22) and 0x3
            val imm12 = ((w ushr 10) and 0xFFF) shl size
            val rn = (w ushr 5) and 0x1F
            val rt = w and 0x1F
            val isLoad = opc != 0
            val is64 = size == 3 || (size == 2 && opc == 2)
            val mnem = when (size) {
                0 -> if (isLoad) "ldrb" else "strb"
                1 -> if (isLoad) "ldrh" else "strh"
                2 -> if (opc == 2) "ldrsw" else if (isLoad) "ldr" else "str"
                else -> if (isLoad) "ldr" else "str"
            }
            val base = reg64(rn, spAllowed = true)
            val offStr = if (imm12 == 0) "[$base]" else "[$base, #0x${imm12.toString(16)}]"
            return DecodedArm64(mnem, "${regSized(rt, is64)}, $offStr")
        }

        // Logical shifted register (AND / ORR / MOV / EOR / ANDS / TST)
        if ((w and 0x1F000000) == 0x0A000000) {
            val is64 = (w ushr 31) != 0
            val opc = (w ushr 29) and 0x3
            val rm = (w ushr 16) and 0x1F
            val imm6 = (w ushr 10) and 0x3F
            val rn = (w ushr 5) and 0x1F
            val rd = w and 0x1F
            if (opc == 1 && rn == 31 && imm6 == 0) {
                return DecodedArm64("mov", "${regSized(rd, is64)}, ${regSized(rm, is64)}")
            }
            if (opc == 3 && rd == 31) {
                return DecodedArm64("tst", "${regSized(rn, is64)}, ${regSized(rm, is64)}")
            }
            val mnem = when (opc) {
                0 -> "and"
                1 -> "orr"
                2 -> "eor"
                else -> "ands"
            }
            return DecodedArm64(mnem, "${regSized(rd, is64)}, ${regSized(rn, is64)}, ${regSized(rm, is64)}")
        }

        // ADD / SUB shifted register
        if ((w and 0x1F200000) == 0x0B000000) {
            val is64 = (w ushr 31) != 0
            val isSub = ((w ushr 30) and 1) != 0
            val setFlags = ((w ushr 29) and 1) != 0
            val rm = (w ushr 16) and 0x1F
            val rn = (w ushr 5) and 0x1F
            val rd = w and 0x1F
            if (setFlags && rd == 31 && isSub) {
                return DecodedArm64("cmp", "${regSized(rn, is64)}, ${regSized(rm, is64)}")
            }
            val mnem = when {
                isSub && setFlags -> "subs"
                isSub -> "sub"
                setFlags -> "adds"
                else -> "add"
            }
            return DecodedArm64(mnem, "${regSized(rd, is64)}, ${regSized(rn, is64)}, ${regSized(rm, is64)}")
        }

        // MUL / MADD (Data-processing 3 source)
        if ((w and 0x7FE08000) == 0x1B000000) {
            val is64 = (w ushr 31) != 0
            val rm = (w ushr 16) and 0x1F
            val ra = (w ushr 10) and 0x1F
            val rn = (w ushr 5) and 0x1F
            val rd = w and 0x1F
            return if (ra == 31) {
                DecodedArm64("mul", "${regSized(rd, is64)}, ${regSized(rn, is64)}, ${regSized(rm, is64)}")
            } else {
                DecodedArm64("madd", "${regSized(rd, is64)}, ${regSized(rn, is64)}, ${regSized(rm, is64)}, ${regSized(ra, is64)}")
            }
        }

        return DecodedArm64(".word", String.format(Locale.US, "0x%08X", w))
    }

    private fun liftArm64ToPseudoC(
        symbol: ElfSymbolInfo,
        insns: List<NativeInstruction>
    ): String {
        val sb = StringBuilder(2048)
        val isJni = symbol.name.startsWith("Java_")
        val isJniOnLoad = symbol.name == "JNI_OnLoad"

        sb.appendLine("// Decompiled Native Function (AArch64 / ARM64)")
        sb.appendLine("// Symbol: ${symbol.name} @ ${symbol.valueHex} (${symbol.sectionName.ifBlank { ".text" }})")
        sb.appendLine()

        val sig = when {
            isJniOnLoad -> "jint JNI_OnLoad(JavaVM *vm, void *reserved)"
            isJni -> "int64_t ${symbol.name}(JNIEnv *env, jobject thiz, int64_t x2, int64_t x3)"
            else -> "int64_t ${symbol.name}(int64_t x0, int64_t x1, int64_t x2, int64_t x3)"
        }
        sb.appendLine("$sig {")

        val adrpBase = HashMap<String, Long>()
        var lastCmp = "flags"

        for (insn in insns) {
            val m = insn.mnemonic
            val ops = insn.operands
            when {
                m == "nop" || m == "paciasp" || m == "autiasp" || m == "bti" -> Unit
                m == "stp" && ops.contains("x29, x30") -> {
                    sb.appendLine("    // prologue: save frame pointer & link register ($ops)")
                }
                m == "ldp" && ops.contains("x29, x30") -> {
                    sb.appendLine("    // epilogue: restore frame pointer & link register")
                }
                m == "sub" && ops.startsWith("sp, sp,") -> {
                    sb.appendLine("    // allocate stack frame (${ops.substringAfterLast(',').trim()} bytes)")
                }
                m == "add" && ops.startsWith("sp, sp,") -> {
                    sb.appendLine("    // release stack frame (${ops.substringAfterLast(',').trim()} bytes)")
                }
                m == "adrp" -> {
                    val dst = ops.substringBefore(',').trim()
                    val page = ops.substringAfter("0x", "").trim().toLongOrNull(16)
                    if (page != null) adrpBase[dst] = page
                }
                m == "add" -> {
                    val p = ops.split(',').map { it.trim() }
                    if (p.size == 3) {
                        val page = adrpBase[p[1]]
                        val off = p[2].removePrefix("#0x").toLongOrNull(16)
                        if (page != null && off != null) {
                            val resolved = String.format(Locale.US, "0x%X", page + off)
                            sb.appendLine("    ${p[0]} = (void *)$resolved;")
                        } else {
                            sb.appendLine("    ${p[0]} = ${p[1]} + ${p[2].removePrefix("#")};")
                        }
                    }
                }
                m == "sub" -> {
                    val p = ops.split(',').map { it.trim() }
                    if (p.size == 3) {
                        sb.appendLine("    ${p[0]} = ${p[1]} - ${p[2].removePrefix("#")};")
                    }
                }
                m == "mov" || m == "movz" -> {
                    val p = ops.split(',').map { it.trim() }
                    if (p.size >= 2) {
                        sb.appendLine("    ${p[0]} = ${p[1].removePrefix("#")};")
                    }
                }
                m == "movk" -> {
                    val p = ops.split(',').map { it.trim() }
                    if (p.size >= 2) {
                        sb.appendLine("    ${p[0]} |= ${p[1].removePrefix("#")}; // movk $ops")
                    }
                }
                m == "ldr" || m == "ldrb" || m == "ldrh" || m == "ldrsw" -> {
                    val dst = ops.substringBefore(',').trim()
                    val mem = ops.substringAfter(',').trim()
                    val cast = when (m) {
                        "ldrb" -> "*(uint8_t *)"
                        "ldrh" -> "*(uint16_t *)"
                        "ldrsw" -> "*(int32_t *)"
                        else -> if (dst.startsWith("w")) "*(uint32_t *)" else "*(int64_t *)"
                    }
                    sb.appendLine("    $dst = $cast(${formatMemExpr(mem)});")
                }
                m == "str" || m == "strb" || m == "strh" -> {
                    val src = ops.substringBefore(',').trim()
                    val mem = ops.substringAfter(',').trim()
                    val cast = when (m) {
                        "strb" -> "*(uint8_t *)"
                        "strh" -> "*(uint16_t *)"
                        else -> if (src.startsWith("w")) "*(uint32_t *)" else "*(int64_t *)"
                    }
                    sb.appendLine("    $cast(${formatMemExpr(mem)}) = $src;")
                }
                m == "cmp" -> {
                    val p = ops.split(',').map { it.trim() }
                    if (p.size == 2) lastCmp = "${p[0]} vs ${p[1].removePrefix("#")}"
                }
                m == "tst" -> {
                    val p = ops.split(',').map { it.trim() }
                    if (p.size == 2) lastCmp = "(${p[0]} & ${p[1]})"
                }
                m == "cbz" || m == "cbnz" -> {
                    val p = ops.split(',').map { it.trim() }
                    if (p.size == 2) {
                        val opStr = if (m == "cbz") "==" else "!="
                        sb.appendLine("    if (${p[0]} $opStr 0) goto loc_${p[1].removePrefix("0x")};")
                    }
                }
                m.startsWith("b.") -> {
                    val cond = m.removePrefix("b.")
                    sb.appendLine("    if ($cond($lastCmp)) goto loc_${ops.removePrefix("0x")};")
                }
                m == "bl" -> {
                    val target = ops.trim()
                    sb.appendLine("    x0 = $target(x0, x1, x2, x3);")
                }
                m == "blr" -> {
                    sb.appendLine("    x0 = ((int64_t (*)(...))${ops.trim()})(x0, x1, x2, x3);")
                }
                m == "b" -> {
                    sb.appendLine("    return ${ops.trim()}(x0, x1, x2, x3); // tail call / branch")
                }
                m == "ret" -> {
                    sb.appendLine("    return x0;")
                }
                m == "svc" -> {
                    sb.appendLine("    syscall(${ops.removePrefix("#")});")
                }
                m == "and" || m == "orr" || m == "eor" || m == "mul" -> {
                    val p = ops.split(',').map { it.trim() }
                    val sym = when (m) {
                        "and" -> "&"
                        "orr" -> "|"
                        "eor" -> "^"
                        else -> "*"
                    }
                    if (p.size == 3) sb.appendLine("    ${p[0]} = ${p[1]} $sym ${p[2]};")
                }
                else -> {
                    sb.appendLine("    // ${insn.addressHex}: $m $ops")
                }
            }
        }

        sb.appendLine("}")
        return sb.toString()
    }

    private fun formatMemExpr(mem: String): String {
        val inner = mem.removePrefix("[").substringBefore("]")
        val parts = inner.split(',').map { it.trim() }
        return if (parts.size == 2) {
            "${parts[0]} + ${parts[1].removePrefix("#")}"
        } else {
            inner
        }
    }

    private fun disassembleGenericWords(
        bytes: ByteArray,
        startVaddr: Long,
        machineName: String,
        maxInstructions: Int = 128
    ): List<NativeInstruction> {
        val result = ArrayList<NativeInstruction>(minOf(bytes.size / 4, maxInstructions))
        var offset = 0
        var count = 0
        while (offset + 4 <= bytes.size && count < maxInstructions) {
            val b0 = bytes[offset].toInt() and 0xFF
            val b1 = bytes[offset + 1].toInt() and 0xFF
            val b2 = bytes[offset + 2].toInt() and 0xFF
            val b3 = bytes[offset + 3].toInt() and 0xFF
            val word = (b3 shl 24) or (b2 shl 16) or (b1 shl 8) or b0
            val pc = startVaddr + offset
            result.add(
                NativeInstruction(
                    addressHex = String.format(Locale.US, "0x%08X", pc),
                    rawHex = String.format(Locale.US, "%02X %02X %02X %02X", b0, b1, b2, b3),
                    mnemonic = ".word",
                    operands = String.format(Locale.US, "0x%08X", word),
                    comment = machineName
                )
            )
            offset += 4
            count++
        }
        return result
    }

    private fun buildGenericPseudoC(
        elf: ElfAnalysis,
        symbol: ElfSymbolInfo,
        insns: List<NativeInstruction>
    ): String = buildString {
        appendLine("// Native Function Breakdown (${elf.machineName})")
        appendLine("// Symbol: ${symbol.name} @ ${symbol.valueHex}")
        appendLine("// Ghidra Processor: ${elf.ghidraLanguageId} / ${elf.ghidraCompilerSpec}")
        appendLine("// Inspect the Disassembly tab or export the Ghidra bundle for full ${elf.machineName} decompilation.")
        appendLine()
        appendLine("void ${symbol.name}(void) {")
        appendLine("    // ${insns.size} 32-bit instruction words loaded from ${symbol.sectionName.ifBlank { ".text" }}")
        appendLine("}")
    }
}
