package com.example.parser

import com.example.model.ApkPrintableString
import com.example.model.DexSummary
import com.example.model.ManifestAnalysis
import com.example.model.StringFindingCategory
import java.io.InputStream

object ApkStringScanner {

    private val urlRegex = Regex("""(?:https?|wss?|ftp)://[^\s"'<>\\]{4,}""", RegexOption.IGNORE_CASE)
    private val ipv4Regex = Regex("""\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b""")
    private val emailRegex = Regex("""[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,12}""")
    private val keyTokenRegex = Regex(
        """(AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]{16,}|pk_live_[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{20,}|-----BEGIN [A-Z ]+ KEY-----|Bearer\s+[A-Za-z0-9\-._~+/]+=*)"""
    )
    private val secretHintRegex = Regex(
        """(?i)(api[_-]?key|client[_-]?secret|auth[_-]?token|private[_-]?key|password|passwd|SecretKeySpec|aws_secret|firebase_url)\s*[:=]?"""
    )
    private val pathRegex = Regex("""^(/data/data/|/sdcard/|/storage/emulated/|/system/bin/|/proc/self/|/vendor/lib)""")

    class Collector(private val maxTotalStrings: Int = 8000) {
        private val maxGenericPrintable = (maxTotalStrings / 2).coerceAtLeast(1)
        private val seen = HashSet<String>(minOf(maxTotalStrings, 4096))
        private val highSignalFindings = ArrayList<ApkPrintableString>(1024)
        private val printableFindings = ArrayList<ApkPrintableString>(minOf(maxGenericPrintable, 2048))
        private var nextId = 1

        val isHighSignalFull: Boolean
            get() = highSignalFindings.size >= maxTotalStrings

        val isPrintableFull: Boolean
            get() = printableFindings.size >= maxGenericPrintable

        fun remainingDexSampleBudget(): Int {
            val used = highSignalFindings.size + printableFindings.size
            return (maxTotalStrings - used).coerceIn(0, 2000)
        }

        fun record(raw: String, source: String) {
            if (highSignalFindings.size >= maxTotalStrings) return
            val s = raw.trim()
            if (s.length < 4 || s.length > 400) return
            if (s in seen) return
            val category = classify(s)
            val isPriority = category.isPotentialLeak || category == StringFindingCategory.CRYPTO_JNI
            if (!isPriority && printableFindings.size >= maxGenericPrintable) return
            if (!seen.add(s)) return

            val item = ApkPrintableString(
                id = nextId++,
                value = s,
                sourceFile = source,
                category = category
            )
            if (isPriority) {
                highSignalFindings.add(item)
            } else {
                printableFindings.add(item)
            }
        }

        fun scanManifest(manifest: ManifestAnalysis?) {
            manifest?.decodedXml?.lineSequence()?.forEach { line ->
                urlRegex.findAll(line).forEach { m -> record(m.value, "AndroidManifest.xml") }
                emailRegex.findAll(line).forEach { m -> record(m.value, "AndroidManifest.xml") }
            }
        }

        fun scanNativeBinary(path: String, bytes: ByteArray, minLen: Int = 5, maxPerBinary: Int = 900) {
            if (isHighSignalFull) return
            val sb = StringBuilder(64)
            var extracted = 0
            for (b in bytes) {
                val c = b.toInt() and 0xFF
                if (c in 0x20..0x7E) {
                    if (sb.length < 400) sb.append(c.toChar())
                } else {
                    if (sb.length >= minLen) {
                        val str = sb.toString()
                        record(str, path)
                        extracted++
                        if (extracted >= maxPerBinary || isHighSignalFull) {
                            sb.setLength(0)
                            break
                        }
                    }
                    sb.setLength(0)
                }
            }
            if (sb.length >= minLen && extracted < maxPerBinary && !isHighSignalFull) {
                record(sb.toString(), path)
            }
        }

        fun scanNativeStream(
            path: String,
            input: InputStream,
            minLen: Int = 5,
            maxPerBinary: Int = 900,
            maxBytesToScan: Long = 24L * 1024L * 1024L
        ) {
            if (isHighSignalFull) return
            val buf = ByteArray(16 * 1024)
            val sb = StringBuilder(64)
            var extracted = 0
            var totalRead = 0L
            while (totalRead < maxBytesToScan && extracted < maxPerBinary && !isHighSignalFull) {
                val toRead = minOf(buf.size.toLong(), maxBytesToScan - totalRead).toInt()
                val n = input.read(buf, 0, toRead)
                if (n <= 0) break
                totalRead += n
                for (i in 0 until n) {
                    val c = buf[i].toInt() and 0xFF
                    if (c in 0x20..0x7E) {
                        if (sb.length < 400) sb.append(c.toChar())
                    } else {
                        if (sb.length >= minLen) {
                            record(sb.toString(), path)
                            extracted++
                            if (extracted >= maxPerBinary || isHighSignalFull) {
                                sb.setLength(0)
                                return
                            }
                        }
                        sb.setLength(0)
                    }
                }
            }
            if (sb.length >= minLen && extracted < maxPerBinary && !isHighSignalFull) {
                record(sb.toString(), path)
            }
        }

        fun scanAssetText(path: String, bytes: ByteArray) {
            if (isHighSignalFull) return
            val text = runCatching { String(bytes, Charsets.UTF_8) }.getOrNull() ?: return
            text.lineSequence().take(400).forEach { line ->
                val trimmed = line.trim()
                if (trimmed.length in 5..300 && trimmed.all { !it.isISOControl() || it == '\t' }) {
                    record(trimmed, path)
                }
            }
        }

        fun scanDexSummary(dex: DexSummary) {
            dex.notableStrings.forEach { record(it.value, dex.entryName) }
            dex.sampleStrings.forEach { record(it, dex.entryName) }
        }

        fun buildResults(): List<ApkPrintableString> {
            val genericRoom = (maxTotalStrings - highSignalFindings.size).coerceAtLeast(0)
            val combined = ArrayList<ApkPrintableString>(
                highSignalFindings.size + minOf(genericRoom, printableFindings.size)
            )
            combined.addAll(highSignalFindings)
            if (genericRoom > 0 && printableFindings.isNotEmpty()) {
                val count = minOf(genericRoom, printableFindings.size)
                for (i in 0 until count) {
                    combined.add(printableFindings[i])
                }
            }
            return combined.sortedWith(
                compareByDescending<ApkPrintableString> { it.category.isPotentialLeak }
                    .thenBy { it.category.ordinal }
                    .thenBy { it.id }
            )
        }
    }

    fun scanAll(
        dexFiles: List<DexSummary>,
        manifest: ManifestAnalysis?,
        nativeBuffers: List<Pair<String, ByteArray>>,
        assetTextBuffers: List<Pair<String, ByteArray>>,
        maxTotalStrings: Int = 8000
    ): List<ApkPrintableString> {
        val collector = Collector(maxTotalStrings)
        collector.scanManifest(manifest)
        nativeBuffers.forEach { (path, bytes) ->
            collector.scanNativeBinary(path, bytes, minLen = 5, maxPerBinary = 1200)
        }
        assetTextBuffers.forEach { (path, bytes) ->
            collector.scanAssetText(path, bytes)
        }
        dexFiles.forEach { dex ->
            collector.scanDexSummary(dex)
        }
        return collector.buildResults()
    }

    private fun classify(s: String): StringFindingCategory {
        return when {
            keyTokenRegex.containsMatchIn(s) -> StringFindingCategory.API_KEY_TOKEN
            urlRegex.containsMatchIn(s) -> StringFindingCategory.URL_ENDPOINT
            emailRegex.containsMatchIn(s) -> StringFindingCategory.EMAIL
            isLikelyIpv4(s) -> StringFindingCategory.IP_ADDRESS
            secretHintRegex.containsMatchIn(s) -> StringFindingCategory.SECRET_HINT
            pathRegex.containsMatchIn(s) -> StringFindingCategory.FILE_PATH
            s.startsWith("Java_") || s == "JNI_OnLoad" || s.contains("javax/crypto") || s.contains("Cipher") ->
                StringFindingCategory.CRYPTO_JNI
            else -> StringFindingCategory.PRINTABLE
        }
    }

    private fun isLikelyIpv4(s: String): Boolean {
        val match = ipv4Regex.find(s) ?: return false
        val ip = match.value
        if (ip == "0.0.0.0" || ip == "127.0.0.1" && s.length > 30) return false
        // Avoid matching version-like strings like 1.2.3.4 in resource labels unless standalone or in URL/host
        return !ip.startsWith("0.") && s.length <= 64
    }
}
