package com.example.parser

import com.example.model.ElfAnalysis
import com.example.model.ElfSectionInfo
import com.example.model.ElfSymbolInfo
import java.io.File
import java.io.RandomAccessFile
import java.util.Locale

object ElfParser {

    private interface ElfSource {
        val size: Long
        var littleEndian: Boolean
        fun u8At(offset: Long): Int
        fun u16At(offset: Long): Int
        fun i32At(offset: Long): Int
        fun u32At(offset: Long): Long
        fun u64At(offset: Long): Long
        fun readBytes(offset: Long, len: Int): ByteArray
        fun readCStringAt(offset: Long, maxLen: Int = 512): String
    }

    private class ByteArrayElfSource(private val bytes: ByteArray) : ElfSource {
        private val cursor = BinaryCursor(bytes, littleEndian = true)
        override val size: Long get() = bytes.size.toLong()
        override var littleEndian: Boolean
            get() = cursor.littleEndian
            set(value) { cursor.littleEndian = value }

        override fun u8At(offset: Long): Int =
            if (offset < 0 || offset >= bytes.size) 0 else (bytes[offset.toInt()].toInt() and 0xFF)

        override fun u16At(offset: Long): Int =
            if (offset < 0 || offset + 2 > bytes.size) 0 else cursor.u16At(offset.toInt())

        override fun i32At(offset: Long): Int =
            if (offset < 0 || offset + 4 > bytes.size) 0 else cursor.i32At(offset.toInt())

        override fun u32At(offset: Long): Long =
            if (offset < 0 || offset + 4 > bytes.size) 0L else cursor.u32At(offset.toInt())

        override fun u64At(offset: Long): Long =
            if (offset < 0 || offset + 8 > bytes.size) 0L else cursor.u64At(offset.toInt())

        override fun readBytes(offset: Long, len: Int): ByteArray {
            if (offset < 0 || len <= 0 || offset >= bytes.size) return ByteArray(0)
            val safeLen = minOf(len, (bytes.size - offset.toInt()).coerceAtLeast(0))
            return bytes.copyOfRange(offset.toInt(), offset.toInt() + safeLen)
        }

        override fun readCStringAt(offset: Long, maxLen: Int): String =
            if (offset < 0 || offset >= bytes.size) "" else cursor.readCStringAt(offset.toInt(), maxLen)
    }

    private class RafElfSource(private val raf: RandomAccessFile) : ElfSource {
        override val size: Long = raf.length()
        override var littleEndian: Boolean = true
        private val scratch = ByteArray(8)

        override fun u8At(offset: Long): Int {
            if (offset < 0 || offset >= size) return 0
            raf.seek(offset)
            return raf.read().coerceAtLeast(0)
        }

        override fun u16At(offset: Long): Int {
            if (offset < 0 || offset + 2 > size) return 0
            raf.seek(offset)
            raf.readFully(scratch, 0, 2)
            val b0 = scratch[0].toInt() and 0xFF
            val b1 = scratch[1].toInt() and 0xFF
            return if (littleEndian) (b1 shl 8) or b0 else (b0 shl 8) or b1
        }

        override fun u32At(offset: Long): Long {
            if (offset < 0 || offset + 4 > size) return 0L
            raf.seek(offset)
            raf.readFully(scratch, 0, 4)
            val b0 = scratch[0].toLong() and 0xFFL
            val b1 = scratch[1].toLong() and 0xFFL
            val b2 = scratch[2].toLong() and 0xFFL
            val b3 = scratch[3].toLong() and 0xFFL
            return if (littleEndian) {
                (b3 shl 24) or (b2 shl 16) or (b1 shl 8) or b0
            } else {
                (b0 shl 24) or (b1 shl 16) or (b2 shl 8) or b3
            }
        }

        override fun i32At(offset: Long): Int = u32At(offset).toInt()

        override fun u64At(offset: Long): Long {
            if (offset < 0 || offset + 8 > size) return 0L
            raf.seek(offset)
            raf.readFully(scratch, 0, 8)
            val c = BinaryCursor(scratch, littleEndian = littleEndian)
            return c.u64At(0)
        }

        override fun readBytes(offset: Long, len: Int): ByteArray {
            if (offset < 0 || len <= 0 || offset >= size) return ByteArray(0)
            val safeLen = minOf(len.toLong(), size - offset).toInt()
            val out = ByteArray(safeLen)
            raf.seek(offset)
            raf.readFully(out)
            return out
        }

        override fun readCStringAt(offset: Long, maxLen: Int): String {
            if (offset < 0 || offset >= size) return ""
            val safeMax = minOf(maxLen.toLong(), size - offset).toInt()
            val buf = ByteArray(safeMax)
            raf.seek(offset)
            val n = raf.read(buf, 0, safeMax)
            if (n <= 0) return ""
            var end = 0
            while (end < n && buf[end].toInt() != 0) end++
            return String(buf, 0, end, Charsets.UTF_8)
        }
    }

    fun parse(
        entryPath: String,
        bytes: ByteArray,
        sourceSplitName: String = "base.apk",
        sourceApkPath: String = "",
        directFilePath: String? = null
    ): ElfAnalysis? =
        parseSource(entryPath, ByteArrayElfSource(bytes), sourceSplitName, sourceApkPath, directFilePath)

    fun parseFile(
        entryPath: String,
        file: File,
        sourceSplitName: String = "base.apk",
        sourceApkPath: String = "",
        directFilePath: String? = null
    ): ElfAnalysis? {
        if (!file.exists() || file.length() < 52) return null
        return RandomAccessFile(file, "r").use { raf ->
            parseSource(entryPath, RafElfSource(raf), sourceSplitName, sourceApkPath, directFilePath)
        }
    }

    private fun parseSource(
        entryPath: String,
        src: ElfSource,
        sourceSplitName: String,
        sourceApkPath: String,
        directFilePath: String?
    ): ElfAnalysis? {
        if (src.size < 52) return null
        if (src.u8At(0) != 0x7F ||
            src.u8At(1) != 'E'.code ||
            src.u8At(2) != 'L'.code ||
            src.u8At(3) != 'F'.code
        ) {
            return null
        }

        val eiClass = src.u8At(4)
        val eiData = src.u8At(5)
        val is64 = eiClass == 2
        val littleEndian = eiData != 2
        src.littleEndian = littleEndian

        val elfClassLabel = if (is64) "ELF64" else "ELF32"
        val endianLabel = if (littleEndian) "LSB (Little Endian)" else "MSB (Big Endian)"

        val eType = src.u16At(16)
        val eMachine = src.u16At(18)

        val entryPoint: Long
        val shOff: Long
        val phNum: Int
        val shEntSize: Int
        val shNum: Int
        val shStrNdx: Int

        if (is64) {
            if (src.size < 64) return null
            entryPoint = src.u64At(24)
            shOff = src.u64At(40)
            phNum = src.u16At(56)
            shEntSize = src.u16At(58)
            shNum = src.u16At(60)
            shStrNdx = src.u16At(62)
        } else {
            entryPoint = src.u32At(24)
            shOff = src.u32At(32)
            phNum = src.u16At(44)
            shEntSize = src.u16At(46)
            shNum = src.u16At(48)
            shStrNdx = src.u16At(50)
        }

        val sections = parseSections(
            src = src,
            is64 = is64,
            shOff = shOff,
            shEntSize = shEntSize,
            shNum = shNum,
            shStrNdx = shStrNdx
        )

        val symbols = parseAllSymbols(
            src = src,
            is64 = is64,
            shOff = shOff,
            shEntSize = shEntSize,
            shNum = shNum,
            sections = sections
        )

        val jniExports = symbols.filter { it.isJni }.map { it.name }
        val hasJniOnLoad = symbols.any { it.name == "JNI_OnLoad" }
        val abi = extractAbiFromPath(entryPath)
        val fileName = entryPath.substringAfterLast('/')
        val (machineName, ghidraLang, ghidraCompiler) = mapMachineToGhidra(eMachine, is64, littleEndian)

        return ElfAnalysis(
            entryPath = entryPath,
            fileName = fileName,
            abi = abi,
            fileSize = src.size,
            elfClass = elfClassLabel,
            endianness = endianLabel,
            machineName = machineName,
            ghidraLanguageId = ghidraLang,
            ghidraCompilerSpec = ghidraCompiler,
            elfType = mapElfType(eType),
            entryPointHex = String.format(Locale.US, "0x%X", entryPoint),
            programHeadersCount = phNum,
            sections = sections,
            dynamicSymbols = symbols,
            jniExports = jniExports,
            hasJniOnLoad = hasJniOnLoad,
            sourceSplitName = sourceSplitName,
            sourceApkPath = sourceApkPath,
            directFilePath = directFilePath
        )
    }

    private data class RawSection(
        val nameIdx: Int,
        val type: Int,
        val flags: Long,
        val addr: Long,
        val offset: Long,
        val size: Long,
        val link: Int,
        val entSize: Long
    )

    private fun parseSections(
        src: ElfSource,
        is64: Boolean,
        shOff: Long,
        shEntSize: Int,
        shNum: Int,
        shStrNdx: Int
    ): List<ElfSectionInfo> {
        if (shOff <= 0 || shNum <= 0 || shEntSize <= 0 || shNum > 512) return emptyList()
        val rawSections = ArrayList<RawSection>(shNum)
        for (i in 0 until shNum) {
            val base = shOff + i.toLong() * shEntSize
            if (base < 0 || base + shEntSize > src.size) break
            val sec = if (is64) {
                RawSection(
                    nameIdx = src.i32At(base),
                    type = src.i32At(base + 4),
                    flags = src.u64At(base + 8),
                    addr = src.u64At(base + 16),
                    offset = src.u64At(base + 24),
                    size = src.u64At(base + 32),
                    link = src.i32At(base + 40),
                    entSize = src.u64At(base + 56)
                )
            } else {
                RawSection(
                    nameIdx = src.i32At(base),
                    type = src.i32At(base + 4),
                    flags = src.u32At(base + 8),
                    addr = src.u32At(base + 12),
                    offset = src.u32At(base + 16),
                    size = src.u32At(base + 20),
                    link = src.i32At(base + 24),
                    entSize = src.u32At(base + 36)
                )
            }
            rawSections.add(sec)
        }

        val shStrSec = rawSections.getOrNull(shStrNdx)
        val shStrTabOffset = shStrSec?.offset ?: -1L
        val cachedStrTab = if (shStrSec != null && shStrSec.size in 1L..(2L * 1024L * 1024L)) {
            val bytes = src.readBytes(shStrSec.offset, shStrSec.size.toInt())
            BinaryCursor(bytes)
        } else {
            null
        }
        return rawSections.mapIndexed { idx, raw ->
            val name = if (shStrTabOffset >= 0 && raw.nameIdx >= 0) {
                cachedStrTab?.readCStringAt(raw.nameIdx) ?: src.readCStringAt(shStrTabOffset + raw.nameIdx)
            } else {
                ""
            }.ifEmpty { if (idx == 0) "<NULL>" else ".sec_$idx" }

            ElfSectionInfo(
                index = idx,
                name = name,
                typeName = mapSectionType(raw.type),
                flags = buildSectionFlags(raw.flags),
                addrHex = String.format(Locale.US, "0x%08X", raw.addr),
                offsetHex = String.format(Locale.US, "0x%08X", raw.offset),
                sizeBytes = raw.size,
                vaddr = raw.addr,
                fileOffset = raw.offset
            )
        }
    }

    private fun parseAllSymbols(
        src: ElfSource,
        is64: Boolean,
        shOff: Long,
        shEntSize: Int,
        shNum: Int,
        sections: List<ElfSectionInfo>
    ): List<ElfSymbolInfo> {
        val seen = HashSet<String>()
        val combined = ArrayList<ElfSymbolInfo>()

        val targetIndices = sections.mapIndexedNotNull { idx, sec ->
            if (sec.name == ".dynsym" || sec.typeName == "DYNSYM" ||
                sec.name == ".symtab" || sec.typeName == "SYMTAB"
            ) idx else null
        }

        for (secIdx in targetIndices) {
            parseSymbolSection(src, is64, shOff, shEntSize, shNum, secIdx, sections, seen, combined)
            if (combined.size >= 6000) break
        }

        return combined.sortedWith(
            compareByDescending<ElfSymbolInfo> { it.isJni }
                .thenByDescending { it.canDisassemble }
                .thenByDescending { it.isExported }
                .thenBy { it.name }
        )
    }

    private fun parseSymbolSection(
        src: ElfSource,
        is64: Boolean,
        shOff: Long,
        shEntSize: Int,
        shNum: Int,
        symSecIdx: Int,
        sections: List<ElfSectionInfo>,
        seen: HashSet<String>,
        result: MutableList<ElfSymbolInfo>
    ) {
        val base = shOff + symSecIdx.toLong() * shEntSize
        if (base < 0 || base + shEntSize > src.size) return

        val symOffset: Long
        val symSize: Long
        val linkIdx: Int
        val symEntSize: Long

        if (is64) {
            symOffset = src.u64At(base + 24)
            symSize = src.u64At(base + 32)
            linkIdx = src.i32At(base + 40)
            symEntSize = src.u64At(base + 56).let { if (it > 0) it else 24L }
        } else {
            symOffset = src.u32At(base + 16)
            symSize = src.u32At(base + 20)
            linkIdx = src.i32At(base + 24)
            symEntSize = src.u32At(base + 36).let { if (it > 0) it else 16L }
        }

        if (linkIdx < 0 || linkIdx >= shNum) return
        val strSecBase = shOff + linkIdx.toLong() * shEntSize
        if (strSecBase < 0 || strSecBase + shEntSize > src.size) return
        val dynStrOffset = if (is64) src.u64At(strSecBase + 24) else src.u32At(strSecBase + 16)
        val dynStrSize = if (is64) src.u64At(strSecBase + 32) else src.u32At(strSecBase + 20)
        val cachedDynStr = if (dynStrOffset >= 0 && dynStrSize in 1L..(4L * 1024L * 1024L)) {
            BinaryCursor(src.readBytes(dynStrOffset, dynStrSize.toInt()))
        } else {
            null
        }

        val count = (symSize / symEntSize).toInt().coerceIn(0, 6000)

        for (i in 0 until count) {
            if (result.size >= 6000) break
            val pos = symOffset + i * symEntSize
            if (pos < 0 || pos + symEntSize > src.size) break
            val stName: Int
            val stInfo: Int
            val stShndx: Int
            val stValue: Long
            val stSize: Long
            if (is64) {
                stName = src.i32At(pos)
                stInfo = src.u8At(pos + 4)
                stShndx = src.u16At(pos + 6)
                stValue = src.u64At(pos + 8)
                stSize = src.u64At(pos + 16)
            } else {
                stName = src.i32At(pos)
                stValue = src.u32At(pos + 4)
                stSize = src.u32At(pos + 8)
                stInfo = src.u8At(pos + 12)
                stShndx = src.u16At(pos + 14)
            }

            if (stName <= 0) continue
            val name = cachedDynStr?.readCStringAt(stName) ?: src.readCStringAt(dynStrOffset + stName)
            if (name.isEmpty()) continue
            if (!seen.add("$name@$stValue")) continue

            val bind = (stInfo shr 4) and 0xF
            val type = stInfo and 0xF
            val isExported = stShndx != 0 && stShndx < 0xFF00 && (bind == 1 || bind == 2)
            val isJni = name.startsWith("Java_") || name == "JNI_OnLoad" || name == "JNI_OnUnload"

            val ownerSection = sections.getOrNull(stShndx)
            val mappedFileOffset = if (ownerSection != null && stValue >= ownerSection.vaddr) {
                val delta = stValue - ownerSection.vaddr
                if (delta < ownerSection.sizeBytes) ownerSection.fileOffset + delta else -1L
            } else {
                -1L
            }

            result.add(
                ElfSymbolInfo(
                    name = name,
                    binding = when (bind) {
                        0 -> "LOCAL"
                        1 -> "GLOBAL"
                        2 -> "WEAK"
                        else -> "OTHER($bind)"
                    },
                    type = when (type) {
                        0 -> "NOTYPE"
                        1 -> "OBJECT"
                        2 -> "FUNC"
                        3 -> "SECTION"
                        else -> "TYPE($type)"
                    },
                    isExported = isExported,
                    isJni = isJni,
                    valueHex = String.format(Locale.US, "0x%X", stValue),
                    vaddr = stValue,
                    sizeBytes = stSize,
                    fileOffset = mappedFileOffset,
                    sectionName = ownerSection?.name ?: ""
                )
            )
        }
    }

    private fun extractAbiFromPath(path: String): String {
        val parts = path.split('/')
        val libIdx = parts.indexOf("lib")
        return if (libIdx >= 0 && libIdx + 2 < parts.size) parts[libIdx + 1] else "unknown"
    }

    private fun mapElfType(eType: Int): String = when (eType) {
        1 -> "ET_REL (Relocatable)"
        2 -> "ET_EXEC (Executable)"
        3 -> "ET_DYN (Shared Object)"
        4 -> "ET_CORE (Core)"
        else -> "ET_$eType"
    }

    private fun mapSectionType(type: Int): String = when (type) {
        0 -> "NULL"
        1 -> "PROGBITS"
        2 -> "SYMTAB"
        3 -> "STRTAB"
        4 -> "RELA"
        5 -> "HASH"
        6 -> "DYNAMIC"
        7 -> "NOTE"
        8 -> "NOBITS"
        9 -> "REL"
        11 -> "DYNSYM"
        14 -> "INIT_ARRAY"
        15 -> "FINI_ARRAY"
        0x6ffffff6 -> "GNU_HASH"
        0x6ffffffe -> "VERNEED"
        0x6fffffff -> "VERSYM"
        else -> "0x${type.toString(16)}"
    }

    private fun buildSectionFlags(flags: Long): String {
        val sb = StringBuilder()
        if ((flags and 0x1L) != 0L) sb.append('W')
        if ((flags and 0x2L) != 0L) sb.append('A')
        if ((flags and 0x4L) != 0L) sb.append('X')
        return if (sb.isEmpty()) "-" else sb.toString()
    }

    private fun mapMachineToGhidra(
        eMachine: Int,
        is64: Boolean,
        littleEndian: Boolean
    ): Triple<String, String, String> {
        val endian = if (littleEndian) "LE" else "BE"
        return when (eMachine) {
            40 -> Triple("ARM (32-bit)", "ARM:$endian:32:v7", "default")
            183 -> Triple("AArch64 (ARM64)", "AARCH64:$endian:64:v8A", "default")
            3 -> Triple("x86 (IA-32)", "x86:$endian:32:default", "gcc")
            62 -> Triple("x86-64 (AMD64)", "x86:$endian:64:default", "gcc")
            8 -> Triple("MIPS", "MIPS:$endian:${if (is64) 64 else 32}:default", "default")
            243 -> Triple("RISC-V", "RISCV:$endian:${if (is64) 64 else 32}:RV${if (is64) 64 else 32}GC", "default")
            else -> Triple("Machine($eMachine)", "UNKNOWN:$endian:${if (is64) 64 else 32}:default", "default")
        }
    }
}
