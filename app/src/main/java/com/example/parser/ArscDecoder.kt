package com.example.parser

import java.util.Locale

/**
 * Lightweight parser for Android compiled resource tables (resources.arsc).
 * Decodes package metadata, resource type specs, key string pools, and global string pool entries.
 */
object ArscDecoder {
    private const val RES_STRING_POOL_TYPE = 0x0001
    private const val RES_TABLE_TYPE = 0x0002
    private const val RES_TABLE_PACKAGE_TYPE = 0x0200
    private const val UTF8_FLAG = 1 shl 8

    fun decodeSummary(bytes: ByteArray, maxStringsToDisplay: Int = 500): String {
        if (bytes.size < 12) return "<!-- Invalid or empty resources.arsc -->"
        val cursor = BinaryCursor(bytes, littleEndian = true)
        val type = cursor.u16At(0)
        if (type != RES_TABLE_TYPE) {
            return "<!-- Not a valid RES_TABLE_TYPE chunk (found 0x${type.toString(16)}) -->"
        }

        val headerSize = cursor.u16At(2)
        val tableSize = cursor.i32At(4).coerceAtMost(bytes.size)
        val packageCount = cursor.i32At(8)

        val sb = StringBuilder(4096)
        sb.appendLine("# Android Resource Table (resources.arsc)")
        sb.appendLine("table_size_bytes = $tableSize")
        sb.appendLine("package_count    = $packageCount")
        sb.appendLine()

        var pos = headerSize
        var globalStrings: List<String> = emptyList()
        var totalGlobalStrings = 0

        while (pos + 8 <= tableSize) {
            val chunkType = cursor.u16At(pos)
            val chunkHeaderSize = cursor.u16At(pos + 2)
            val chunkSize = cursor.i32At(pos + 4)
            if (chunkSize < 8 || pos + chunkSize > bytes.size) break

            when (chunkType) {
                RES_STRING_POOL_TYPE -> {
                    val (count, strings) = parseStringPoolBounded(bytes, pos, chunkSize, maxStringsToDisplay)
                    totalGlobalStrings = count
                    globalStrings = strings
                }

                RES_TABLE_PACKAGE_TYPE -> {
                    val pkgId = cursor.i32At(pos + 8)
                    val pkgName = readUtf16FixedString(bytes, pos + 12, 128)
                    val typeStringsRel = cursor.i32At(pos + 268)
                    val keyStringsRel = cursor.i32At(pos + 276)

                    sb.appendLine("## Package 0x${String.format(Locale.US, "%02X", pkgId)}: $pkgName")

                    if (typeStringsRel > 0 && pos + typeStringsRel + 8 <= pos + chunkSize) {
                        val tPos = pos + typeStringsRel
                        val tSize = cursor.i32At(tPos + 4)
                        if (tSize >= 8 && tPos + tSize <= bytes.size) {
                            val (tCount, typeNames) = parseStringPoolBounded(bytes, tPos, tSize, 128)
                            sb.appendLine("Resource Types ($tCount): ${typeNames.joinToString(", ")}")
                        }
                    }

                    if (keyStringsRel > 0 && pos + keyStringsRel + 8 <= pos + chunkSize) {
                        val kPos = pos + keyStringsRel
                        val kSize = cursor.i32At(kPos + 4)
                        if (kSize >= 8 && kPos + kSize <= bytes.size) {
                            val (kCount, keyNames) = parseStringPoolBounded(bytes, kPos, kSize, 250)
                            sb.appendLine("Resource Keys ($kCount total, showing ${keyNames.size}):")
                            keyNames.forEach { key ->
                                if (key.isNotBlank()) sb.appendLine("  @res/$key")
                            }
                        }
                    }
                    sb.appendLine()
                }
            }

            pos += if (chunkSize > 0) chunkSize else chunkHeaderSize.coerceAtLeast(8)
        }

        if (globalStrings.isNotEmpty()) {
            sb.appendLine("## Global String Pool ($totalGlobalStrings total, showing ${globalStrings.size})")
            globalStrings.forEachIndexed { idx, value ->
                if (value.isNotBlank()) {
                    val sanitized = value.replace("\n", "\\n").take(240)
                    sb.appendLine("  [$idx] \"$sanitized\"")
                }
            }
        }

        return sb.toString()
    }

    private fun readUtf16FixedString(bytes: ByteArray, offset: Int, maxChars: Int): String {
        val sb = StringBuilder(64)
        for (i in 0 until maxChars) {
            val p = offset + i * 2
            if (p + 2 > bytes.size) break
            val ch = ((bytes[p + 1].toInt() and 0xFF) shl 8) or (bytes[p].toInt() and 0xFF)
            if (ch == 0) break
            sb.append(ch.toChar())
        }
        return sb.toString()
    }

    private fun parseStringPoolBounded(
        bytes: ByteArray,
        chunkPos: Int,
        chunkSize: Int,
        limit: Int
    ): Pair<Int, List<String>> {
        val cursor = BinaryCursor(bytes, littleEndian = true)
        val stringCount = cursor.i32At(chunkPos + 8).coerceIn(0, 500_000)
        val flags = cursor.i32At(chunkPos + 16)
        val stringsStart = cursor.i32At(chunkPos + 20)
        val isUtf8 = (flags and UTF8_FLAG) != 0

        val offsetsBase = chunkPos + 28
        val dataBase = chunkPos + stringsStart
        val toRead = minOf(stringCount, limit)
        val result = ArrayList<String>(toRead)

        for (i in 0 until toRead) {
            val offPos = offsetsBase + i * 4
            if (offPos + 4 > chunkPos + chunkSize) break
            val rel = cursor.i32At(offPos)
            val abs = dataBase + rel
            if (abs < 0 || abs >= chunkPos + chunkSize) {
                result.add("")
                continue
            }
            if (isUtf8) {
                var p = abs
                val b0 = bytes[p++].toInt() and 0xFF
                if ((b0 and 0x80) != 0 && p < bytes.size) p++
                var byteLen = if (p < bytes.size) bytes[p++].toInt() and 0xFF else 0
                if ((byteLen and 0x80) != 0 && p < bytes.size) {
                    val bLow = bytes[p++].toInt() and 0xFF
                    byteLen = ((byteLen and 0x7F) shl 8) or bLow
                }
                val safeLen = byteLen.coerceIn(0, (bytes.size - p).coerceAtLeast(0))
                result.add(String(bytes, p, safeLen, Charsets.UTF_8))
            } else {
                var p = abs
                if (p + 2 > bytes.size) {
                    result.add("")
                    continue
                }
                var charLen = cursor.u16At(p)
                p += 2
                if ((charLen and 0x8000) != 0 && p + 2 <= bytes.size) {
                    charLen = ((charLen and 0x7FFF) shl 16) or cursor.u16At(p)
                    p += 2
                }
                val byteLen = (charLen * 2).coerceIn(0, (bytes.size - p).coerceAtLeast(0))
                result.add(String(bytes, p, byteLen, Charsets.UTF_16LE))
            }
        }
        return stringCount to result
    }
}
