package com.example.parser

import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import com.example.model.ApkAnalysis
import com.example.model.ApkEntryInfo
import com.example.model.ApkSplitInfo
import com.example.model.DalvikInstruction
import com.example.model.DecodedEntryContent
import com.example.model.DexClassInfo
import com.example.model.DexMethodInfo
import com.example.model.DexSummary
import com.example.model.ElfAnalysis
import com.example.model.ElfSymbolInfo
import com.example.model.EntryCategory
import com.example.model.HexDumpLine
import com.example.model.ManifestAnalysis
import com.example.model.NativeFunctionDecompilation
import java.io.File
import java.io.InputStream
import java.io.RandomAccessFile
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile

class LoadedApkSession(
    val analysis: ApkAnalysis,
    private val seedHandles: Map<String, ParsedDexHandle> = emptyMap()
) {
    private val handleLock = Any()
    private val dexSummaryByKey: Map<String, DexSummary> = analysis.dexFiles.associateBy { it.dexKey }

    @Volatile
    private var cachedDexKey: String? = null

    @Volatile
    private var cachedHandle: ParsedDexHandle? = null

    private fun getOrLoadDexHandle(dexKey: String): ParsedDexHandle? {
        seedHandles[dexKey]?.let { return it }
        val fallbackEntryName = dexKey.substringAfter("::")
        seedHandles[fallbackEntryName]?.let { return it }

        synchronized(handleLock) {
            if (cachedDexKey == dexKey && cachedHandle != null) {
                return cachedHandle
            }
            // Drop previously cached DEX buffer before allocating the next one.
            cachedDexKey = null
            cachedHandle = null

            val summary = dexSummaryByKey[dexKey]
                ?: analysis.dexFiles.firstOrNull { it.entryName == dexKey || it.entryName == fallbackEntryName }
            val apkPath = summary?.sourceApkPath?.ifBlank { analysis.cachedApkPath }
                ?: analysis.cachedApkPath
            val entryName = summary?.entryName ?: fallbackEntryName
            val splitName = summary?.sourceSplitName ?: "base.apk"

            val file = File(apkPath)
            if (!file.exists() || !file.canRead()) return null
            val loaded = ZipFile(file).use { zip ->
                val entry = zip.getEntry(entryName) ?: return null
                zip.getInputStream(entry).use { input ->
                    val bytes = BinaryFormatters.readStreamBounded(
                        input = input,
                        maxBytes = 64 * 1024 * 1024,
                        expectedSize = entry.size
                    )
                    DexParser.parseHandleForDisassembly(
                        entryName = entryName,
                        bytes = bytes,
                        sourceSplitName = splitName,
                        sourceApkPath = apkPath
                    )
                }
            }
            cachedDexKey = dexKey
            cachedHandle = loaded
            return loaded
        }
    }

    /**
     * Hydrates a lazily indexed class (loading all fields & methods) and produces
     * both Decompiled Java and Smali source in a single pass over the active DEX handle.
     */
    fun loadClassBreakdown(dexKey: String, cls: DexClassInfo): Triple<DexClassInfo, String, String> {
        val handle = getOrLoadDexHandle(dexKey)
        val hydrated = handle?.hydrateClass(cls) ?: cls
        val javaSource = DalvikDecompiler.decompileClass(hydrated, handle)
        val smaliSource = SmaliGenerator.generateClassSmali(hydrated, handle)
        return Triple(hydrated, javaSource, smaliSource)
    }

    fun disassembleMethod(dexKey: String, method: DexMethodInfo): List<DalvikInstruction> {
        return getOrLoadDexHandle(dexKey)?.disassemble(method) ?: emptyList()
    }

    fun generateClassSmali(dexKey: String, cls: DexClassInfo): String {
        val handle = getOrLoadDexHandle(dexKey)
        val hydrated = handle?.hydrateClass(cls) ?: cls
        return SmaliGenerator.generateClassSmali(hydrated, handle)
    }

    /**
     * Streams ONLY the targeted function bytes from the .so (whether on disk in nativeLibraryDir
     * or inside a base/split APK zip) so even 200+ MB native binaries use ~32 KB of RAM.
     */
    fun decompileNativeSymbol(elf: ElfAnalysis, symbol: ElfSymbolInfo): NativeFunctionDecompilation? {
        if (symbol.fileOffset < 0L) return null
        val readLen = if (symbol.sizeBytes > 0L) {
            symbol.sizeBytes.coerceIn(64L, 4096L).toInt()
        } else {
            1024
        }

        val codeBytes: ByteArray = if (!elf.directFilePath.isNullOrBlank()) {
            readFileSlice(File(elf.directFilePath), symbol.fileOffset, readLen)
        } else {
            val apkPath = elf.sourceApkPath.ifBlank { analysis.cachedApkPath }
            readZipEntrySlice(File(apkPath), elf.entryPath, symbol.fileOffset, readLen)
        }

        if (codeBytes.isEmpty()) return null
        return NativeDisassembler.decompileFunction(elf, symbol, codeBytes)
    }

    fun readDecodedEntry(entry: ApkEntryInfo): DecodedEntryContent {
        val sourcePath = entry.sourceApkPath.ifBlank { analysis.cachedApkPath }
        val sourceFile = File(sourcePath)
        if (!sourceFile.exists() || !sourceFile.canRead()) {
            return DecodedEntryContent(
                entryPath = entry.path,
                sourceSplitName = entry.sourceSplitName,
                formatLabel = "Unavailable",
                decodedText = "// Source file is no longer accessible: $sourcePath",
                hexLines = emptyList()
            )
        }

        // Direct on-disk .so file from nativeLibraryDir
        if (entry.sourceSplitName == "nativeLibraryDir" &&
            !sourcePath.endsWith(".apk", ignoreCase = true)
        ) {
            val preview = readFileSlice(sourceFile, 0L, 16 * 1024)
            return DecodedEntryContent(
                entryPath = entry.path,
                sourceSplitName = entry.sourceSplitName,
                formatLabel = "Native ELF Binary (Hex)",
                decodedText = null,
                hexLines = BinaryFormatters.buildHexDump(preview, 16 * 1024)
            )
        }

        return ZipFile(sourceFile).use { zip ->
            val zipEntry = zip.getEntry(entry.path)
            if (zipEntry == null) {
                return@use DecodedEntryContent(
                    entryPath = entry.path,
                    sourceSplitName = entry.sourceSplitName,
                    formatLabel = "Missing Entry",
                    decodedText = "// Entry not found inside ${entry.sourceSplitName}",
                    hexLines = emptyList()
                )
            }

            val lower = entry.path.lowercase(Locale.US)
            when {
                lower == "resources.arsc" -> {
                    val bytes = zip.getInputStream(zipEntry).use { input ->
                        BinaryFormatters.readStreamBounded(input, 16 * 1024 * 1024, zipEntry.size)
                    }
                    DecodedEntryContent(
                        entryPath = entry.path,
                        sourceSplitName = entry.sourceSplitName,
                        formatLabel = "Decoded ARSC Resource Table",
                        decodedText = ArscDecoder.decodeSummary(bytes, maxStringsToDisplay = 600),
                        hexLines = BinaryFormatters.buildHexDump(bytes, 8192)
                    )
                }

                lower == "resources.pb" || lower.endsWith("/resources.pb") -> {
                    val bytes = zip.getInputStream(zipEntry).use { input ->
                        BinaryFormatters.readStreamBounded(input, 16 * 1024 * 1024, zipEntry.size)
                    }
                    DecodedEntryContent(
                        entryPath = entry.path,
                        sourceSplitName = entry.sourceSplitName,
                        formatLabel = "Decoded AAB Resource Table (resources.pb)",
                        decodedText = ProtoAabDecoder.decodeResourceTable(bytes),
                        hexLines = BinaryFormatters.buildHexDump(bytes, 8192)
                    )
                }

                lower.endsWith(".pb") -> {
                    val bytes = zip.getInputStream(zipEntry).use { input ->
                        BinaryFormatters.readStreamBounded(input, 4 * 1024 * 1024, zipEntry.size)
                    }
                    DecodedEntryContent(
                        entryPath = entry.path,
                        sourceSplitName = entry.sourceSplitName,
                        formatLabel = "Decoded Protobuf (.pb)",
                        decodedText = ProtoAabDecoder.decodeGenericProtobuf(bytes),
                        hexLines = BinaryFormatters.buildHexDump(bytes, 8192)
                    )
                }

                lower.endsWith("/manifest/androidmanifest.xml") -> {
                    val bytes = zip.getInputStream(zipEntry).use { input ->
                        BinaryFormatters.readStreamBounded(input, 8 * 1024 * 1024, zipEntry.size)
                    }
                    DecodedEntryContent(
                        entryPath = entry.path,
                        sourceSplitName = entry.sourceSplitName,
                        formatLabel = "Decoded AAB Protobuf Manifest",
                        decodedText = ProtoAabDecoder.decodeManifest(bytes).decodedXml,
                        hexLines = BinaryFormatters.buildHexDump(bytes, 8192)
                    )
                }

                lower.endsWith(".xml") -> {
                    val bytes = zip.getInputStream(zipEntry).use { input ->
                        BinaryFormatters.readStreamBounded(input, 4 * 1024 * 1024, zipEntry.size)
                    }
                    val isBinaryAxml = bytes.size >= 8 &&
                        bytes[0] == 0x03.toByte() &&
                        bytes[1] == 0x00.toByte()
                    val trimmedHead = bytes.firstOrNull { it != ' '.code.toByte() && it != '\n'.code.toByte() && it != '\r'.code.toByte() && it != '\t'.code.toByte() }
                    val isPlainXml = trimmedHead == '<'.code.toByte()
                    val (label, decoded) = when {
                        isBinaryAxml -> "Decoded Binary XML (AXML)" to AxmlDecoder.decode(bytes).decodedXml
                        isPlainXml -> "XML Source" to String(bytes, Charsets.UTF_8)
                        else -> {
                            val protoXml = ProtoAabDecoder.decodeXmlNode(bytes)
                            if (protoXml != null) "Decoded AAB Protobuf XML" to protoXml
                            else "XML Text" to String(bytes, Charsets.UTF_8)
                        }
                    }
                    DecodedEntryContent(
                        entryPath = entry.path,
                        sourceSplitName = entry.sourceSplitName,
                        formatLabel = label,
                        decodedText = decoded,
                        hexLines = BinaryFormatters.buildHexDump(bytes, 8192)
                    )
                }

                isInspectableTextPath(lower) -> {
                    val bytes = zip.getInputStream(zipEntry).use { input ->
                        BinaryFormatters.readStreamBounded(input, 512 * 1024, zipEntry.size)
                    }
                    val asText = if (looksMostlyPrintable(bytes)) String(bytes, Charsets.UTF_8) else null
                    DecodedEntryContent(
                        entryPath = entry.path,
                        sourceSplitName = entry.sourceSplitName,
                        formatLabel = if (asText != null) "Plaintext / Config" else "Binary Hex Dump",
                        decodedText = asText,
                        hexLines = BinaryFormatters.buildHexDump(bytes, 16 * 1024)
                    )
                }

                else -> {
                    val bytes = zip.getInputStream(zipEntry).use { input ->
                        BinaryFormatters.readStreamBounded(input, 16 * 1024, zipEntry.size)
                    }
                    val asText = if (bytes.isNotEmpty() && looksMostlyPrintable(bytes)) {
                        String(bytes, Charsets.UTF_8)
                    } else {
                        null
                    }
                    DecodedEntryContent(
                        entryPath = entry.path,
                        sourceSplitName = entry.sourceSplitName,
                        formatLabel = if (asText != null) "UTF-8 Text Preview" else "Binary Hex Dump",
                        decodedText = asText,
                        hexLines = BinaryFormatters.buildHexDump(bytes, 16 * 1024)
                    )
                }
            }
        }
    }

    fun readEntryHexDump(entryPath: String, maxBytes: Int = 8192): List<HexDumpLine> {
        val matched = analysis.entries.firstOrNull { it.path == entryPath }
        val apkPath = matched?.sourceApkPath?.ifBlank { analysis.cachedApkPath }
            ?: analysis.cachedApkPath
        val file = File(apkPath)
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

    private fun readFileSlice(file: File, offset: Long, length: Int): ByteArray {
        if (!file.exists() || !file.canRead() || offset < 0L || length <= 0) return ByteArray(0)
        return runCatching {
            RandomAccessFile(file, "r").use { raf ->
                if (offset >= raf.length()) return@use ByteArray(0)
                val safeLen = minOf(length.toLong(), raf.length() - offset).toInt()
                val buf = ByteArray(safeLen)
                raf.seek(offset)
                raf.readFully(buf)
                buf
            }
        }.getOrDefault(ByteArray(0))
    }

    private fun readZipEntrySlice(zipFile: File, entryPath: String, offset: Long, length: Int): ByteArray {
        if (!zipFile.exists() || !zipFile.canRead() || offset < 0L || length <= 0) return ByteArray(0)
        return runCatching {
            ZipFile(zipFile).use { zip ->
                val entry = zip.getEntry(entryPath) ?: return@use ByteArray(0)
                zip.getInputStream(entry).use { input ->
                    if (!skipFully(input, offset)) return@use ByteArray(0)
                    val out = ByteArray(length)
                    var total = 0
                    while (total < length) {
                        val n = input.read(out, total, length - total)
                        if (n <= 0) break
                        total += n
                    }
                    if (total == length) out else out.copyOf(total)
                }
            }
        }.getOrDefault(ByteArray(0))
    }

    private fun skipFully(input: InputStream, bytesToSkip: Long): Boolean {
        var remaining = bytesToSkip
        val scratch = ByteArray(32 * 1024)
        while (remaining > 0L) {
            val skipped = input.skip(remaining)
            if (skipped > 0L) {
                remaining -= skipped
            } else {
                val toRead = minOf(scratch.size.toLong(), remaining).toInt()
                val n = input.read(scratch, 0, toRead)
                if (n <= 0) return false
                remaining -= n
            }
        }
        return true
    }

    private fun isInspectableTextPath(lower: String): Boolean {
        return lower.endsWith(".txt") ||
            lower.endsWith(".json") ||
            lower.endsWith(".properties") ||
            lower.endsWith(".mf") ||
            lower.endsWith(".sf") ||
            lower.endsWith(".cfg") ||
            lower.endsWith(".conf") ||
            lower.endsWith(".yml") ||
            lower.endsWith(".yaml") ||
            lower.endsWith(".js") ||
            lower.endsWith(".css") ||
            lower.endsWith(".html") ||
            lower.endsWith(".md") ||
            lower.endsWith(".pro") ||
            lower.endsWith(".map") ||
            lower.endsWith(".version") ||
            lower.endsWith(".kotlin_builtins") ||
            lower.endsWith("/license") ||
            lower.endsWith("/notice") ||
            lower == "meta-inf/manifest.mf"
    }

    private fun looksMostlyPrintable(bytes: ByteArray): Boolean {
        if (bytes.isEmpty()) return false
        val sampleLen = minOf(bytes.size, 2048)
        var printable = 0
        for (i in 0 until sampleLen) {
            val c = bytes[i].toInt() and 0xFF
            if (c == 0) return false
            if (c in 32..126 || c == 9 || c == 10 || c == 13 || c >= 0xC2) {
                printable++
            }
        }
        return printable * 100 / sampleLen >= 85
    }
}

object ApkArchiveParser {

    private val dexEntryRegex = Regex("^(?:[^/]+/dex/)?classes\\d*\\.dex$")

    private fun isNativeSoEntry(path: String): Boolean =
        (path.startsWith("lib/") || path.contains("/lib/")) && path.endsWith(".so")

    private fun isAabManifestEntry(path: String): Boolean =
        path.endsWith("/manifest/AndroidManifest.xml")

    private data class ApkSource(
        val splitName: String,
        val file: File,
        val isBase: Boolean
    )

    fun parseFromUri(context: Context, uri: Uri): LoadedApkSession {
        val workspaceDir = prepareWorkspaceDir(context)
        val displayName = resolveDisplayName(context, uri)
        val targetFile = File(workspaceDir, "current_target.apk")

        context.contentResolver.openInputStream(uri)?.use { input ->
            targetFile.outputStream().use { output ->
                input.copyTo(output, bufferSize = 64 * 1024)
            }
        } ?: error("Unable to open selected APK stream.")

        return parseArchiveOrSplitBundle(targetFile, displayName, workspaceDir)
    }

    fun parseFromFilePath(context: Context, filePath: String, displayName: String): LoadedApkSession {
        val sourceFile = File(filePath)
        require(sourceFile.exists() && sourceFile.canRead()) {
            "Selected APK file cannot be read from storage."
        }
        val workspaceDir = prepareWorkspaceDir(context)
        return parseArchiveOrSplitBundle(sourceFile, displayName, workspaceDir)
    }

    /**
     * Pulls 100% of an installed application's readable package files (base.apk + ALL split APKs
     * + any extracted .so libraries in nativeLibraryDir) directly without duplicating multi-GB APKs
     * into cache storage.
     */
    fun parseInstalledPackage(
        context: Context,
        baseApkPath: String,
        splitApkPaths: List<String>,
        displayName: String,
        nativeLibraryDir: String? = null
    ): LoadedApkSession {
        val baseFile = File(baseApkPath)
        require(baseFile.exists() && baseFile.canRead()) {
            "Installed application base.apk cannot be read from storage."
        }
        val sources = mutableListOf<ApkSource>()
        sources.add(ApkSource(splitName = baseFile.name.ifBlank { "base.apk" }, file = baseFile, isBase = true))

        val seenPaths = HashSet<String>().apply { add(baseFile.absolutePath) }
        splitApkPaths.forEach { splitPath ->
            val splitFile = File(splitPath)
            if (splitFile.exists() && splitFile.canRead() && seenPaths.add(splitFile.absolutePath)) {
                sources.add(
                    ApkSource(
                        splitName = splitFile.name,
                        file = splitFile,
                        isBase = false
                    )
                )
            }
        }

        val scratchDir = prepareWorkspaceDir(context)
        return parsePackageSources(
            sources = sources,
            displayName = displayName,
            nativeLibraryDir = nativeLibraryDir,
            scratchDir = scratchDir
        )
    }

    fun parseSelfApk(context: Context): LoadedApkSession {
        val info = context.applicationInfo
        val basePath = info.sourceDir
        require(!basePath.isNullOrBlank() && File(basePath).exists()) {
            "App source APK is unavailable on this device."
        }
        val splits = (info.splitPublicSourceDirs ?: info.splitSourceDirs)?.toList().orEmpty()
        return parseInstalledPackage(
            context = context,
            baseApkPath = basePath,
            splitApkPaths = splits,
            displayName = "Palometa (${context.packageName})",
            nativeLibraryDir = info.nativeLibraryDir
        )
    }

    /**
     * Pure-Kotlin entrypoint used by JVM unit tests to verify multi-split parsing without Context.
     */
    internal fun parsePackageFilesForTest(
        apkFiles: List<File>,
        displayName: String,
        scratchDir: File,
        nativeLibraryDir: String? = null
    ): LoadedApkSession {
        val sources = apkFiles.mapIndexed { idx, file ->
            ApkSource(
                splitName = file.name.ifBlank { if (idx == 0) "base.apk" else "split_$idx.apk" },
                file = file,
                isBase = idx == 0
            )
        }
        return parsePackageSources(sources, displayName, nativeLibraryDir, scratchDir)
    }

    private fun prepareWorkspaceDir(context: Context): File {
        val workspaceDir = File(context.cacheDir, "workspace").apply { mkdirs() }
        workspaceDir.listFiles()?.forEach { it.deleteRecursively() }
        return workspaceDir
    }

    private fun parseArchiveOrSplitBundle(
        archiveFile: File,
        displayName: String,
        workspaceDir: File
    ): LoadedApkSession {
        validateZipMagic(archiveFile, displayName)

        if (isSplitBundleZip(archiveFile, displayName)) {
            val splitsDir = File(workspaceDir, "extracted_splits").apply { mkdirs() }
            val extractedSources = mutableListOf<ApkSource>()
            ZipFile(archiveFile).use { zip ->
                val enumEntries = zip.entries()
                while (enumEntries.hasMoreElements()) {
                    val entry = enumEntries.nextElement()
                    if (entry.isDirectory) continue
                    if (entry.name.endsWith(".apk", ignoreCase = true)) {
                        val safeFileName = entry.name.substringAfterLast('/')
                            .replace(Regex("[^a-zA-Z0-9._-]"), "_")
                            .ifBlank { "split_${extractedSources.size}.apk" }
                        val outFile = File(splitsDir, safeFileName)
                        zip.getInputStream(entry).use { input ->
                            outFile.outputStream().use { output ->
                                input.copyTo(output, bufferSize = 64 * 1024)
                            }
                        }
                        val isBase = safeFileName.equals("base.apk", ignoreCase = true) ||
                            safeFileName.contains("base", ignoreCase = true)
                        extractedSources.add(ApkSource(safeFileName, outFile, isBase))
                    }
                }
            }
            if (extractedSources.isNotEmpty()) {
                val ordered = extractedSources.sortedWith(
                    compareByDescending<ApkSource> { it.isBase }.thenBy { it.splitName }
                ).mapIndexed { index, src ->
                    src.copy(isBase = index == 0)
                }
                return parsePackageSources(
                    sources = ordered,
                    displayName = displayName,
                    nativeLibraryDir = null,
                    scratchDir = workspaceDir
                )
            }
        }

        val singleSplitName = if (displayName.endsWith(".aab", ignoreCase = true)) {
            displayName.substringAfterLast('/')
        } else {
            "base.apk"
        }
        return parsePackageSources(
            sources = listOf(ApkSource(splitName = singleSplitName, file = archiveFile, isBase = true)),
            displayName = displayName,
            nativeLibraryDir = null,
            scratchDir = workspaceDir
        )
    }

    private fun isSplitBundleZip(file: File, displayName: String): Boolean {
        val lowerName = displayName.lowercase(Locale.US)
        if (lowerName.endsWith(".apks") || lowerName.endsWith(".xapk")) return true
        return runCatching {
            ZipFile(file).use { zip ->
                if (zip.getEntry("AndroidManifest.xml") != null) return@use false
                val entries = zip.entries()
                while (entries.hasMoreElements()) {
                    val e = entries.nextElement()
                    if (!e.isDirectory && e.name.endsWith(".apk", ignoreCase = true)) {
                        return@use true
                    }
                }
                false
            }
        }.getOrDefault(false)
    }

    private fun validateZipMagic(file: File, displayName: String) {
        require(file.length() >= 4) { "Selected file is too small to be a valid .apk archive." }
        val header = ByteArray(4)
        file.inputStream().use { it.read(header) }
        require(header[0] == 0x50.toByte() && header[1] == 0x4B.toByte()) {
            "'$displayName' is not a valid APK/ZIP archive."
        }
    }

    private fun parsePackageSources(
        sources: List<ApkSource>,
        displayName: String,
        nativeLibraryDir: String?,
        scratchDir: File
    ): LoadedApkSession {
        require(sources.isNotEmpty()) { "No readable APK files found in package." }
        val baseSource = sources.first()
        validateZipMagic(baseSource.file, displayName)

        val startMs = System.currentTimeMillis()
        val sha256 = BinaryFormatters.digestFile(baseSource.file, "SHA-256")
        val md5 = BinaryFormatters.digestFile(baseSource.file, "MD5")

        val splitInfos = mutableListOf<ApkSplitInfo>()
        val entries = mutableListOf<ApkEntryInfo>()
        var manifestAnalysis: ManifestAnalysis? = null
        val dexSummaries = mutableListOf<DexSummary>()
        val elfAnalyses = mutableListOf<ElfAnalysis>()
        val stringCollector = ApkStringScanner.Collector(maxTotalStrings = 10_000)

        var totalSizeBytes = 0L
        var scannedNativeCount = 0
        var scannedAssetCount = 0
        var hasV1Signature = false

        for (src in sources) {
            if (!src.file.exists() || !src.file.canRead()) continue
            val apkSize = src.file.length()
            totalSizeBytes += apkSize
            var splitEntryCount = 0

            ZipFile(src.file).use { zip ->
                val enumEntries = zip.entries()
                while (enumEntries.hasMoreElements()) {
                    val entry = enumEntries.nextElement()
                    if (entry.isDirectory) continue
                    splitEntryCount++

                    val path = entry.name
                    val category = classifyEntry(path)
                    if (src.isBase && category == EntryCategory.SIGNATURE &&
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
                            compressionMethod = if (entry.method == ZipEntry.DEFLATED) "DEFLATED" else "STORED",
                            sourceSplitName = src.splitName,
                            sourceApkPath = src.file.absolutePath
                        )
                    )

                    when {
                        path == "AndroidManifest.xml" && (src.isBase || manifestAnalysis == null) -> {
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

                        isAabManifestEntry(path) && (path == "base/manifest/AndroidManifest.xml" || manifestAnalysis == null) -> {
                            zip.getInputStream(entry).use { input ->
                                val bytes = BinaryFormatters.readStreamBounded(
                                    input = input,
                                    maxBytes = 8 * 1024 * 1024,
                                    expectedSize = entry.size
                                )
                                manifestAnalysis = ProtoAabDecoder.decodeManifest(bytes).also { decoded ->
                                    stringCollector.scanManifest(decoded)
                                }
                            }
                        }

                        dexEntryRegex.matches(path) -> {
                            zip.getInputStream(entry).use { input ->
                                val bytes = BinaryFormatters.readStreamBounded(
                                    input = input,
                                    maxBytes = 64 * 1024 * 1024,
                                    expectedSize = entry.size
                                )
                                val sampleBudget = minOf(2500, stringCollector.remainingDexSampleBudget())
                                // Index 100% of class_defs across 100% of classes*.dex in base + all splits/AAB modules
                                DexParser.parseIndexOnly(
                                    entryName = path,
                                    bytes = bytes,
                                    maxSampleStrings = sampleBudget,
                                    sourceSplitName = src.splitName,
                                    sourceApkPath = src.file.absolutePath
                                )?.let { summary ->
                                    stringCollector.scanDexSummary(summary)
                                    dexSummaries.add(summary.copy(sampleStrings = emptyList()))
                                }
                            }
                        }

                        isNativeSoEntry(path) -> {
                            val size = entry.size
                            if (size in 1L..(6L * 1024L * 1024L)) {
                                zip.getInputStream(entry).use { input ->
                                    val bytes = BinaryFormatters.readStreamBounded(
                                        input = input,
                                        maxBytes = 6 * 1024 * 1024,
                                        expectedSize = size
                                    )
                                    ElfParser.parse(
                                        entryPath = path,
                                        bytes = bytes,
                                        sourceSplitName = src.splitName,
                                        sourceApkPath = src.file.absolutePath
                                    )?.let { elf ->
                                        elfAnalyses.add(elf)
                                    }
                                    if (scannedNativeCount < 24 && !stringCollector.isHighSignalFull) {
                                        stringCollector.scanNativeBinary(path, bytes, minLen = 5, maxPerBinary = 900)
                                        scannedNativeCount++
                                    }
                                }
                            } else {
                                val tmpElf = File(scratchDir, "tmp_entry.so")
                                try {
                                    zip.getInputStream(entry).use { input ->
                                        tmpElf.outputStream().use { output ->
                                            input.copyTo(output, bufferSize = 32 * 1024)
                                        }
                                    }
                                    ElfParser.parseFile(
                                        entryPath = path,
                                        file = tmpElf,
                                        sourceSplitName = src.splitName,
                                        sourceApkPath = src.file.absolutePath
                                    )?.let { elf ->
                                        elfAnalyses.add(elf)
                                    }
                                    if (scannedNativeCount < 24 && !stringCollector.isHighSignalFull) {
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

                        (path.startsWith("assets/") || path.contains("/assets/") ||
                            path.startsWith("res/raw/") || path.contains("/res/raw/")) &&
                            isLikelyTextAsset(path) &&
                            scannedAssetCount < 32 -> {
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

            splitInfos.add(
                ApkSplitInfo(
                    splitName = src.splitName,
                    sourcePath = src.file.absolutePath,
                    fileSizeBytes = apkSize,
                    entryCount = splitEntryCount,
                    isBase = src.isBase
                )
            )
        }

        // Also pull extracted .so binaries from nativeLibraryDir if not already inside the APK zips
        if (!nativeLibraryDir.isNullOrBlank()) {
            val libDir = File(nativeLibraryDir)
            if (libDir.exists() && libDir.isDirectory && libDir.canRead()) {
                val existingSoNames = elfAnalyses.map { it.fileName }.toHashSet()
                val dirAbiHint = inferAbiFromNativeLibDir(libDir.name)
                libDir.listFiles()?.sortedBy { it.name }?.forEach { soFile ->
                    if (soFile.isFile && soFile.canRead() &&
                        soFile.name.endsWith(".so", ignoreCase = true) &&
                        soFile.name !in existingSoNames
                    ) {
                        val syntheticPath = "lib/$dirAbiHint/${soFile.name}"
                        val parsed = ElfParser.parseFile(
                            entryPath = syntheticPath,
                            file = soFile,
                            sourceSplitName = "nativeLibraryDir",
                            sourceApkPath = "",
                            directFilePath = soFile.absolutePath
                        )
                        if (parsed != null) {
                            val normalizedAbi = if (dirAbiHint == "unknown") {
                                inferAbiFromMachine(parsed.machineName)
                            } else {
                                dirAbiHint
                            }
                            val finalPath = "lib/$normalizedAbi/${soFile.name}"
                            elfAnalyses.add(parsed.copy(entryPath = finalPath, abi = normalizedAbi))
                            entries.add(
                                ApkEntryInfo(
                                    path = finalPath,
                                    category = EntryCategory.NATIVE_SO,
                                    compressedSize = soFile.length(),
                                    uncompressedSize = soFile.length(),
                                    crc32Hex = "EXTRACTED",
                                    compressionMethod = "DISK",
                                    sourceSplitName = "nativeLibraryDir",
                                    sourceApkPath = soFile.absolutePath
                                )
                            )
                            if (scannedNativeCount < 24 && !stringCollector.isHighSignalFull) {
                                runCatching {
                                    soFile.inputStream().use { input ->
                                        stringCollector.scanNativeStream(finalPath, input, minLen = 5, maxPerBinary = 900)
                                    }
                                    scannedNativeCount++
                                }
                            }
                        }
                    }
                }
            }
        }

        val signingSchemes = detectSigningSchemes(baseSource.file, hasV1Signature)
        val sortedDexSummaries = dexSummaries.sortedWith(
            compareBy<DexSummary>({ if (it.sourceSplitName == baseSource.splitName) 0 else 1 }, { it.sourceSplitName }, { it.entryName })
        )
        val printableStrings = stringCollector.buildResults()
        val durationMs = (System.currentTimeMillis() - startMs).coerceAtLeast(1L)

        val analysis = ApkAnalysis(
            fileName = displayName,
            cachedApkPath = baseSource.file.absolutePath,
            fileSizeBytes = totalSizeBytes,
            sha256 = sha256,
            md5 = md5,
            signingSchemes = signingSchemes,
            entries = entries.sortedWith(compareBy({ it.sourceSplitName != baseSource.splitName }, { it.sourceSplitName }, { it.path })),
            manifest = manifestAnalysis,
            dexFiles = sortedDexSummaries,
            elfFiles = elfAnalyses.sortedWith(compareBy({ it.abi }, { it.fileName }, { it.sourceSplitName })),
            printableStrings = printableStrings,
            analysisDurationMs = durationMs,
            splits = splitInfos
        )

        return LoadedApkSession(analysis = analysis)
    }

    private fun inferAbiFromNativeLibDir(folderName: String): String = when (folderName.lowercase(Locale.US)) {
        "arm64", "arm64-v8a" -> "arm64-v8a"
        "arm", "armeabi-v7a" -> "armeabi-v7a"
        "x86_64" -> "x86_64"
        "x86" -> "x86"
        else -> "unknown"
    }

    private fun inferAbiFromMachine(machineName: String): String = when {
        machineName.contains("AArch64", ignoreCase = true) -> "arm64-v8a"
        machineName.contains("ARM", ignoreCase = true) -> "armeabi-v7a"
        machineName.contains("x86-64", ignoreCase = true) -> "x86_64"
        machineName.contains("x86", ignoreCase = true) -> "x86"
        else -> "native"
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
        isNativeSoEntry(path) -> EntryCategory.NATIVE_SO
        path == "AndroidManifest.xml" || isAabManifestEntry(path) -> EntryCategory.MANIFEST
        path == "resources.arsc" || path.endsWith("/resources.pb") || path == "BundleConfig.pb" ||
            path.startsWith("res/") || path.contains("/res/") -> EntryCategory.RESOURCES
        path.startsWith("META-INF/") -> EntryCategory.SIGNATURE
        path.startsWith("assets/") || path.contains("/assets/") -> EntryCategory.ASSETS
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
