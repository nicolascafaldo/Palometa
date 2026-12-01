package com.example.parser

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.model.ApkAnalysis
import com.example.model.ApkEntryInfo
import com.example.model.DalvikInstruction
import com.example.model.DexClassInfo
import com.example.model.DexMethodInfo
import com.example.model.DexSummary
import com.example.model.ElfAnalysis
import com.example.model.EntryCategory
import com.example.model.HexDumpLine
import com.example.model.ManifestAnalysis
import java.io.File
import java.io.RandomAccessFile
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

class LoadedApkSession(
    val analysis: ApkAnalysis,
    private val seedHandles: Map<String, ParsedDexHandle> = emptyMap()
) {
    private val handleLock = Any()
    @Volatile
    private var cachedEntryName: String? = null
    @Volatile
    private var cachedHandle: ParsedDexHandle? = null

    private fun getOrLoadDexHandle(dexEntryName: String): ParsedDexHandle? {
        seedHandles[dexEntryName]?.let { return it }
        synchronized(handleLock) {
            if (cachedEntryName == dexEntryName && cachedHandle != null) {
                return cachedHandle
            }
            // Drop any previously cached DEX buffer before allocating the next one.
            cachedEntryName = null
            cachedHandle = null
            val file = File(analysis.cachedApkPath)
            if (!file.exists()) return null
            val loaded = ZipFile(file).use { zip ->
                val entry = zip.getEntry(dexEntryName) ?: return null
                zip.getInputStream(entry).use { input ->
                    val bytes = BinaryFormatters.readStreamBounded(
                        input = input,
                        maxBytes = 48 * 1024 * 1024,
                        expectedSize = entry.size
                    )
                    DexParser.parseHandleForDisassembly(dexEntryName, bytes)
                }
            }
            cachedEntryName = dexEntryName
            cachedHandle = loaded
            return loaded
        }
    }

    fun disassembleMethod(dexEntryName: String, method: DexMethodInfo): List<DalvikInstruction> {
        return getOrLoadDexHandle(dexEntryName)?.disassemble(method) ?: emptyList()
    }

    fun generateClassSmali(dexEntryName: String, cls: DexClassInfo): String {
        return SmaliGenerator.generateClassSmali(cls, getOrLoadDexHandle(dexEntryName))
    }

    fun readEntryHexDump(entryPath: String, maxBytes: Int = 8192): List<HexDumpLine> {
        val file = File(analysis.cachedApkPath)
        if (!file.exists()) return emptyList()
        return ZipFile(file).use { zip ->
            val entry = zip.getEntry(entryPath) ?: return emptyList()
            zip.getInputStream(entry).use { input ->
                val bytes = BinaryFormatters.readStreamBounded(
                    input = input,
                    maxBytes = maxBytes,
                    expectedSize = entry.size
                )
                BinaryFormatters.buildHexDump(bytes, maxBytes)
            }
        }
    }
}

object ApkArchiveParser {

    private val dexEntryRegex = Regex("^classes\\d*\\.dex$")

    fun parseFromUri(context: Context, uri: Uri): LoadedApkSession {
        val workspaceDir = File(context.cacheDir, "workspace").apply { mkdirs() }
        workspaceDir.listFiles()?.forEach { it.delete() }

        val displayName = resolveDisplayName(context, uri)
        val targetFile = File(workspaceDir, "current_target.apk")

        context.contentResolver.openInputStream(uri)?.use { input ->
            targetFile.outputStream().use { output ->
                input.copyTo(output, bufferSize = 32 * 1024)
            }
        } ?: error("Unable to open selected APK stream.")

        return parseFile(targetFile, displayName)
    }

    fun parseFromFilePath(context: Context, filePath: String, displayName: String): LoadedApkSession {
        val sourceFile = File(filePath)
        require(sourceFile.exists() && sourceFile.canRead()) {
            "Selected APK file cannot be read from storage."
        }
        val workspaceDir = File(context.cacheDir, "workspace").apply { mkdirs() }
        workspaceDir.listFiles()?.forEach { it.delete() }
        val targetFile = File(workspaceDir, "current_target.apk")
        sourceFile.copyTo(targetFile, overwrite = true)
        return parseFile(targetFile, displayName)
    }

    fun parseSelfApk(context: Context): LoadedApkSession {
        val sourcePath = context.applicationInfo.sourceDir
        val sourceFile = File(sourcePath)
        require(sourceFile.exists()) { "App source APK is unavailable on this device." }
        val workspaceDir = File(context.cacheDir, "workspace").apply { mkdirs() }
        workspaceDir.listFiles()?.forEach { it.delete() }
        val targetFile = File(workspaceDir, "self_target.apk")
        sourceFile.copyTo(targetFile, overwrite = true)
        return parseFile(targetFile, "Palometa-self.apk")
    }

    private fun parseFile(apkFile: File, displayName: String): LoadedApkSession {
        require(apkFile.length() >= 4) { "Selected file is too small to be a valid .apk archive." }
        val header = ByteArray(4)
        apkFile.inputStream().use { it.read(header) }
        require(header[0] == 0x50.toByte() && header[1] == 0x4B.toByte()) {
            "'$displayName' is not a valid APK/ZIP archive."
        }
        val startMs = System.currentTimeMillis()
        val fileSize = apkFile.length()
        val sha256 = BinaryFormatters.digestFile(apkFile, "SHA-256")
        val md5 = BinaryFormatters.digestFile(apkFile, "MD5")

        val entries = mutableListOf<ApkEntryInfo>()
        var manifestAnalysis: ManifestAnalysis? = null
        val dexSummaries = mutableListOf<DexSummary>()
        val elfAnalyses = mutableListOf<ElfAnalysis>()
        val stringCollector = ApkStringScanner.Collector(maxTotalStrings = 8000)
        var remainingClassBudget = 6000
        var scannedNativeCount = 0
        var scannedAssetCount = 0
        var hasV1Signature = false

        ZipFile(apkFile).use { zip ->
            val enumEntries = zip.entries()
            while (enumEntries.hasMoreElements()) {
                val entry = enumEntries.nextElement()
                if (entry.isDirectory) continue

                val path = entry.name
                val category = classifyEntry(path)
                if (category == EntryCategory.SIGNATURE &&
                    (path.endsWith(".RSA") || path.endsWith(".DSA") || path.endsWith(".EC") || path.endsWith(".SF"))
                ) {
                    hasV1Signature = true
                }

                entries.add(
                    ApkEntryInfo(
                        path = path,
                        category = category,
                        compressedSize = entry.compressedSize.coerceAtLeast(0L),
                        uncompressedSize = entry.size.coerceAtLeast(0L),
                        crc32Hex = String.format(Locale.US, "%08X", entry.crc),
                        compressionMethod = if (entry.method == ZipEntry.DEFLATED) "DEFLATED" else "STORED"
                    )
                )

                when {
                    path == "AndroidManifest.xml" -> {
                        zip.getInputStream(entry).use { input ->
                            val bytes = BinaryFormatters.readStreamBounded(
                                input = input,
                                maxBytes = 8 * 1024 * 1024,
                                expectedSize = entry.size
                            )
                            manifestAnalysis = AxmlDecoder.decode(bytes).also { decoded ->
                                stringCollector.scanManifest(decoded)
                            }
                        }
                    }
                    dexEntryRegex.matches(path) -> {
                        zip.getInputStream(entry).use { input ->
                            val bytes = BinaryFormatters.readStreamBounded(
                                input = input,
                                maxBytes = 48 * 1024 * 1024,
                                expectedSize = entry.size
                            )
                            val perDexClassCap = minOf(2000, remainingClassBudget)
                            val sampleBudget = minOf(2000, stringCollector.remainingDexSampleBudget())
                            DexParser.parseSummary(
                                entryName = path,
                                bytes = bytes,
                                maxClasses = perDexClassCap,
                                maxSampleStrings = sampleBudget
                            )?.let { summary ->
                                remainingClassBudget = (remainingClassBudget - summary.classes.size).coerceAtLeast(0)
                                stringCollector.scanDexSummary(summary)
                                // Release sampleStrings once indexed into the global string collector.
                                dexSummaries.add(summary.copy(sampleStrings = emptyList()))
                            }
                        }
                    }
                    path.startsWith("lib/") && path.endsWith(".so") -> {
                        val size = entry.size
                        if (size in 1L..(6L * 1024L * 1024L)) {
                            zip.getInputStream(entry).use { input ->
                                val bytes = BinaryFormatters.readStreamBounded(
                                    input = input,
                                    maxBytes = 6 * 1024 * 1024,
                                    expectedSize = size
                                )
                                ElfParser.parse(path, bytes)?.let { elf ->
                                    elfAnalyses.add(elf)
                                }
                                if (scannedNativeCount < 16 && !stringCollector.isHighSignalFull) {
                                    stringCollector.scanNativeBinary(path, bytes, minLen = 5, maxPerBinary = 900)
                                    scannedNativeCount++
                                }
                            }
                        } else {
                            val tmpElf = File(apkFile.parentFile, "tmp_entry.so")
                            try {
                                zip.getInputStream(entry).use { input ->
                                    tmpElf.outputStream().use { output ->
                                        input.copyTo(output, bufferSize = 32 * 1024)
                                    }
                                }
                                ElfParser.parseFile(path, tmpElf)?.let { elf ->
                                    elfAnalyses.add(elf)
                                }
                                if (scannedNativeCount < 16 && !stringCollector.isHighSignalFull) {
                                    tmpElf.inputStream().use { input ->
                                        stringCollector.scanNativeStream(path, input, minLen = 5, maxPerBinary = 900)
                                    }
                                    scannedNativeCount++
                                }
                            } finally {
                                tmpElf.delete()
                            }
                        }
                    }
                    (path.startsWith("assets/") || path.startsWith("res/raw/")) &&
                        isLikelyTextAsset(path) &&
                        scannedAssetCount < 20 -> {
                        zip.getInputStream(entry).use { input ->
                            val bytes = BinaryFormatters.readStreamBounded(
                                input = input,
                                maxBytes = 256 * 1024,
                                expectedSize = entry.size
                            )
                            stringCollector.scanAssetText(path, bytes)
                            scannedAssetCount++
                        }
                    }
                }
            }
        }

        val signingSchemes = detectSigningSchemes(apkFile, hasV1Signature)
        val sortedDexSummaries = dexSummaries.sortedBy { it.entryName }
        val printableStrings = stringCollector.buildResults()

        val durationMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)

        val analysis = ApkAnalysis(
            fileName = displayName,
            cachedApkPath = apkFile.absolutePath,
            fileSizeBytes = fileSize,
            sha256 = sha256,
            md5 = md5,
            signingSchemes = signingSchemes,
            entries = entries.sortedBy { it.path },
            manifest = manifestAnalysis,
            dexFiles = sortedDexSummaries,
            elfFiles = elfAnalyses.sortedWith(compareBy({ it.abi }, { it.fileName })),
            printableStrings = printableStrings,
            analysisDurationMs = durationMs
        )

        return LoadedApkSession(analysis = analysis)
    }

    private fun isLikelyTextAsset(path: String): Boolean {
        val lower = path.lowercase(Locale.US)
        return lower.endsWith(".json") ||
            lower.endsWith(".xml") ||
            lower.endsWith(".txt") ||
            lower.endsWith(".properties") ||
            lower.endsWith(".cfg") ||
            lower.endsWith(".conf") ||
            lower.endsWith(".yaml") ||
            lower.endsWith(".yml") ||
            lower.endsWith(".js")
    }

    private fun classifyEntry(path: String): EntryCategory = when {
        path.endsWith(".dex") -> EntryCategory.DEX
        path.startsWith("lib/") && path.endsWith(".so") -> EntryCategory.NATIVE_SO
        path == "AndroidManifest.xml" -> EntryCategory.MANIFEST
        path == "resources.arsc" || path.startsWith("res/") -> EntryCategory.RESOURCES
        path.startsWith("META-INF/") -> EntryCategory.SIGNATURE
        path.startsWith("assets/") -> EntryCategory.ASSETS
        else -> EntryCategory.OTHER
    }

    private fun detectSigningSchemes(apkFile: File, hasV1: Boolean): List<String> {
        val schemes = mutableListOf<String>()
        if (hasV1) schemes.add("v1 (JAR)")

        runCatching {
            RandomAccessFile(apkFile, "r").use { raf ->
                val len = raf.length()
                if (len < 64) return@use
                val searchWindow = minOf(len, 65560L).toInt()
                val tail = ByteArray(searchWindow)
                raf.seek(len - searchWindow)
                raf.readFully(tail)

                var eocdOffset = -1
                for (i in tail.size - 22 downTo 0) {
                    if (tail[i] == 0x50.toByte() &&
                        tail[i + 1] == 0x4B.toByte() &&
                        tail[i + 2] == 0x05.toByte() &&
                        tail[i + 3] == 0x06.toByte()
                    ) {
                        eocdOffset = i
                        break
                    }
                }
                if (eocdOffset < 0) return@use

                val cursor = BinaryCursor(tail, littleEndian = true)
                val cdOffset = cursor.u32At(eocdOffset + 16)
                if (cdOffset < 32 || cdOffset > len) return@use

                val magicBuf = ByteArray(16)
                raf.seek(cdOffset - 16)
                raf.readFully(magicBuf)
                val magicStr = String(magicBuf, Charsets.US_ASCII)
                if (magicStr == "APK Sig Block 42") {
                    val sizeLow = ByteArray(8)
                    raf.seek(cdOffset - 24)
                    raf.readFully(sizeLow)
                    val blockSize = BinaryCursor(sizeLow, littleEndian = true).u64At(0)
                    val blockStart = (cdOffset - blockSize - 8).coerceAtLeast(0L)
                    val blockLen = (cdOffset - blockStart).toInt().coerceIn(0, 1024 * 1024)
                    val blockBytes = ByteArray(blockLen)
                    raf.seek(blockStart)
                    raf.readFully(blockBytes)

                    val blockText = BinaryFormatters.toHexString(blockBytes)
                    if (blockText.contains("1a870971")) schemes.add("v2 (APK Sig)")
                    if (blockText.contains("c06853f0")) schemes.add("v3 (Key Rotation)")
                }
            }
        }

        return if (schemes.isEmpty()) listOf("Unsigned") else schemes
    }

    private fun resolveDisplayName(context: Context, uri: Uri): String {
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0 && cursor.moveToFirst()) {
                val name = cursor.getString(idx)
                if (!name.isNullOrBlank()) return name
            }
        }
        return uri.lastPathSegment?.substringAfterLast('/') ?: "selected.apk"
    }
}
