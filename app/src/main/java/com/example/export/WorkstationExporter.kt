package com.example.export

import android.content.Context
import com.example.model.ApkAnalysis
import com.example.model.ApkEntryInfo
import com.example.model.DexSummary
import com.example.model.ElfAnalysis
import com.example.model.EntryCategory
import com.example.model.ExportBundlePreview
import com.example.model.ExportConfig
import com.example.model.ExportSuccessInfo
import com.example.parser.ArscDecoder
import com.example.parser.AxmlDecoder
import com.example.parser.BinaryFormatters
import com.example.parser.ProtoAabDecoder
import java.io.File
import java.io.OutputStream
import java.util.Locale
import java.util.zip.ZipEntry
import java.util.zip.ZipFile
import java.util.zip.ZipOutputStream

object WorkstationExporter {

    private fun dexExportPath(splitName: String, entryPath: String): String {
        val fileName = entryPath.substringAfterLast('/')
        if (entryPath.contains("/dex/")) {
            val moduleName = entryPath.substringBefore("/dex/")
            return if (moduleName == "base") "dex/$fileName" else "dex/${sanitizeName(moduleName)}_$fileName"
        }
        return if (splitName.isBlank() || splitName == "base.apk") {
            "dex/$fileName"
        } else {
            "dex/${sanitizeName(splitName.removeSuffix(".apk"))}_$fileName"
        }
    }

    private fun dexExportPath(dex: DexSummary): String = dexExportPath(dex.sourceSplitName, dex.entryName)

    private fun elfExportPath(elf: ElfAnalysis): String = "native/${elf.abi}/${elf.fileName}"

    private fun splitPrefix(splitName: String): String =
        if (splitName.isBlank() || splitName == "base.apk") "" else "${sanitizeName(splitName.removeSuffix(".apk"))}/"

    fun buildPreview(analysis: ApkAnalysis, config: ExportConfig): ExportBundlePreview {
        val included = mutableListOf<String>()
        var estimatedBytes = 0L

        if (config.includeDex) {
            analysis.entries.filter { it.category == EntryCategory.DEX }.forEach {
                included.add(dexExportPath(it.sourceSplitName, it.path))
                estimatedBytes += it.uncompressedSize
            }
        }

        if (config.includeNativeLibs) {
            val activeAbis = config.selectedAbis.ifEmpty { analysis.availableAbis.toSet() }
            analysis.elfFiles.filter { it.abi in activeAbis }.forEach { elf ->
                included.add(elfExportPath(elf))
                estimatedBytes += elf.fileSize
            }
        }

        if (config.includeDecodedManifest && analysis.manifest != null) {
            included.add("decoded/AndroidManifest.xml")
            estimatedBytes += analysis.manifest.decodedXml.length
            analysis.entries.filter {
                (it.path == "AndroidManifest.xml" && it.sourceSplitName != "base.apk") ||
                    (it.path.endsWith("/manifest/AndroidManifest.xml") && it.path != "base/manifest/AndroidManifest.xml")
            }.forEach { splitManifest ->
                val tag = if (splitManifest.path.endsWith("/manifest/AndroidManifest.xml")) {
                    sanitizeName(splitManifest.path.substringBefore("/manifest/"))
                } else {
                    sanitizeName(splitManifest.sourceSplitName.removeSuffix(".apk"))
                }
                included.add("decoded/${tag}_AndroidManifest.xml")
                estimatedBytes += 4096L
            }
        }

        if (config.includeDecodedResources) {
            val arscEntries = analysis.entries.filter { it.path == "resources.arsc" }
            if (arscEntries.isNotEmpty()) {
                included.add("decoded_resources/resources_arsc_summary.txt")
                estimatedBytes += 64 * 1024L
            }
            analysis.entries.filter { it.path == "resources.pb" || it.path.endsWith("/resources.pb") }.forEach { pb ->
                val mod = if (pb.path.contains('/')) "${sanitizeName(pb.path.substringBefore('/'))}_" else ""
                included.add("decoded_resources/${mod}resources_pb_summary.txt")
                estimatedBytes += 64 * 1024L
            }
            if (analysis.entries.any { it.path == "BundleConfig.pb" }) {
                included.add("decoded_resources/BundleConfig_pb.txt")
                estimatedBytes += 8 * 1024L
            }
            val xmlResEntries = analysis.entries.filter {
                (it.path.startsWith("res/") || it.path.contains("/res/")) && it.path.endsWith(".xml", ignoreCase = true)
            }.take(300)
            xmlResEntries.forEach { resEntry ->
                included.add("decoded_resources/${splitPrefix(resEntry.sourceSplitName)}${resEntry.path}")
                estimatedBytes += (resEntry.uncompressedSize * 2).coerceAtMost(256 * 1024L)
            }
        }

        if (config.includeRawSplitApks) {
            if (analysis.splits.isNotEmpty()) {
                analysis.splits.forEach { split ->
                    included.add("apks/${split.splitName}")
                    estimatedBytes += split.fileSizeBytes
                }
            } else {
                included.add("apks/${analysis.fileName}")
                estimatedBytes += analysis.fileSizeBytes
            }
        }

        if (config.includeSigningMeta) {
            analysis.entries.filter { it.category == EntryCategory.SIGNATURE }.forEach { entry ->
                val rel = entry.path.removePrefix("META-INF/")
                included.add("meta/${splitPrefix(entry.sourceSplitName)}$rel")
                estimatedBytes += entry.uncompressedSize
            }
        }

        val manifestJson = buildImportManifestJson(analysis, config)
        val pythonScript = buildGhidraHelperScript(analysis, config)
        val readmeMd = buildReadmeMarkdown(analysis, config)

        if (config.includeGhidraScripts) {
            included.add("ghidra_workspace/import_manifest.json")
            included.add("ghidra_workspace/ghidra_import_helper.py")
            included.add("ghidra_workspace/README_ANALYSIS.md")
            estimatedBytes += manifestJson.length + pythonScript.length + readmeMd.length
        }

        val safeProject = sanitizeName(config.projectName)
        val firstElf = analysis.elfFiles.firstOrNull()
        val firstDex = analysis.dexFiles.firstOrNull()
        val sampleTarget = when {
            firstElf != null -> elfExportPath(firstElf)
            firstDex != null -> dexExportPath(firstDex)
            else -> "dex/classes.dex"
        }
        val headlessCmd = buildString {
            append("analyzeHeadless ~/ghidra_projects ")
            append(safeProject)
            append(" -import ./")
            append(sampleTarget)
            if (firstElf != null) {
                append(" -processor \"${firstElf.ghidraLanguageId}\"")
            } else {
                append(" -processor \"Dalvik:LE:32:default\"")
            }
            append(" -postScript ./ghidra_workspace/ghidra_import_helper.py")
        }

        return ExportBundlePreview(
            includedPaths = included.distinct(),
            estimatedUncompressedBytes = estimatedBytes,
            importManifestJson = manifestJson,
            ghidraPythonScript = pythonScript,
            headlessCommand = headlessCmd
        )
    }

    fun exportToCache(
        context: Context,
        analysis: ApkAnalysis,
        config: ExportConfig
    ): ExportSuccessInfo {
        val exportsDir = File(context.cacheDir, "exports").apply { mkdirs() }
        exportsDir.listFiles()?.forEach { it.delete() }
        val safeName = sanitizeName(config.projectName)
        val outFile = File(exportsDir, "${safeName}_ghidra_bundle.zip")
        val count = outFile.outputStream().use { out ->
            writeZipBundle(analysis, config, out)
        }
        return ExportSuccessInfo(
            fileName = outFile.name,
            byteSize = outFile.length(),
            sha256 = BinaryFormatters.digestFile(outFile, "SHA-256"),
            entryCount = count,
            cachedZipPath = outFile.absolutePath
        )
    }

    fun exportToStream(
        analysis: ApkAnalysis,
        config: ExportConfig,
        outputStream: OutputStream,
        targetName: String
    ): ExportSuccessInfo {
        val count = writeZipBundle(analysis, config, outputStream)
        return ExportSuccessInfo(
            fileName = targetName,
            byteSize = 0L,
            sha256 = analysis.sha256,
            entryCount = count,
            cachedZipPath = ""
        )
    }

    private fun writeZipBundle(
        analysis: ApkAnalysis,
        config: ExportConfig,
        outputStream: OutputStream
    ): Int {
        val baseApk = File(analysis.cachedApkPath)
        require(baseApk.exists()) { "Source APK file missing; please re-open the package." }

        val openZips = LinkedHashMap<String, ZipFile>()
        val writtenPaths = HashSet<String>()
        var writtenEntries = 0
        val activeAbis = config.selectedAbis.ifEmpty { analysis.availableAbis.toSet() }

        fun getZipForPath(apkPath: String): ZipFile? {
            val resolved = apkPath.ifBlank { analysis.cachedApkPath }
            openZips[resolved]?.let { return it }
            val file = File(resolved)
            if (!file.exists() || !file.canRead()) return null
            val zf = runCatching { ZipFile(file) }.getOrNull() ?: return null
            openZips[resolved] = zf
            return zf
        }

        fun writeUniqueText(zos: ZipOutputStream, destPath: String, content: String) {
            if (!writtenPaths.add(destPath)) return
            zos.putNextEntry(ZipEntry(destPath))
            zos.write(content.toByteArray(Charsets.UTF_8))
            zos.closeEntry()
            writtenEntries++
        }

        fun copyUniqueFromZip(zos: ZipOutputStream, apkPath: String, srcEntryPath: String, destPath: String) {
            if (!writtenPaths.add(destPath)) return
            val srcZip = getZipForPath(apkPath) ?: return
            val entry = srcZip.getEntry(srcEntryPath) ?: return
            zos.putNextEntry(ZipEntry(destPath))
            srcZip.getInputStream(entry).use { input ->
                input.copyTo(zos, bufferSize = 64 * 1024)
            }
            zos.closeEntry()
            writtenEntries++
        }

        fun copyUniqueFile(zos: ZipOutputStream, srcFile: File, destPath: String) {
            if (!srcFile.exists() || !srcFile.canRead()) return
            if (!writtenPaths.add(destPath)) return
            zos.putNextEntry(ZipEntry(destPath))
            srcFile.inputStream().use { input ->
                input.copyTo(zos, bufferSize = 64 * 1024)
            }
            zos.closeEntry()
            writtenEntries++
        }

        try {
            ZipOutputStream(outputStream).use { zos ->
                if (config.includeDex) {
                    analysis.entries.filter { it.category == EntryCategory.DEX }.forEach { entry ->
                        val destPath = dexExportPath(entry.sourceSplitName, entry.path)
                        copyUniqueFromZip(zos, entry.sourceApkPath, entry.path, destPath)
                    }
                }

                if (config.includeNativeLibs) {
                    analysis.elfFiles.filter { it.abi in activeAbis }.forEach { elf ->
                        val destPath = elfExportPath(elf)
                        if (!elf.directFilePath.isNullOrBlank()) {
                            copyUniqueFile(zos, File(elf.directFilePath), destPath)
                        } else {
                            copyUniqueFromZip(zos, elf.sourceApkPath, elf.entryPath, destPath)
                        }
                    }
                }

                if (config.includeDecodedManifest && analysis.manifest != null) {
                    writeUniqueText(zos, "decoded/AndroidManifest.xml", analysis.manifest.decodedXml)
                    analysis.entries.filter {
                        (it.path == "AndroidManifest.xml" && it.sourceSplitName != "base.apk") ||
                            (it.path.endsWith("/manifest/AndroidManifest.xml") && it.path != "base/manifest/AndroidManifest.xml")
                    }.forEach { splitManifest ->
                        val srcZip = getZipForPath(splitManifest.sourceApkPath)
                        val ze = srcZip?.getEntry(splitManifest.path)
                        if (srcZip != null && ze != null) {
                            val bytes = srcZip.getInputStream(ze).use { input ->
                                BinaryFormatters.readStreamBounded(input, 4 * 1024 * 1024, ze.size)
                            }
                            val isProto = splitManifest.path.endsWith("/manifest/AndroidManifest.xml")
                            val xml = if (isProto) ProtoAabDecoder.decodeManifest(bytes).decodedXml else AxmlDecoder.decode(bytes).decodedXml
                            val tag = if (isProto) {
                                sanitizeName(splitManifest.path.substringBefore("/manifest/"))
                            } else {
                                sanitizeName(splitManifest.sourceSplitName.removeSuffix(".apk"))
                            }
                            writeUniqueText(zos, "decoded/${tag}_AndroidManifest.xml", xml)
                        }
                    }
                }

                if (config.includeDecodedResources) {
                    val arscEntry = analysis.entries.firstOrNull { it.path == "resources.arsc" }
                    if (arscEntry != null) {
                        val srcZip = getZipForPath(arscEntry.sourceApkPath)
                        val ze = srcZip?.getEntry(arscEntry.path)
                        if (srcZip != null && ze != null) {
                            val bytes = srcZip.getInputStream(ze).use { input ->
                                BinaryFormatters.readStreamBounded(input, 16 * 1024 * 1024, ze.size)
                            }
                            val summary = ArscDecoder.decodeSummary(bytes, maxStringsToDisplay = 1500)
                            writeUniqueText(zos, "decoded_resources/resources_arsc_summary.txt", summary)
                        }
                    }

                    analysis.entries.filter { it.path == "resources.pb" || it.path.endsWith("/resources.pb") }.forEach { pbEntry ->
                        val srcZip = getZipForPath(pbEntry.sourceApkPath)
                        val ze = srcZip?.getEntry(pbEntry.path)
                        if (srcZip != null && ze != null) {
                            val bytes = srcZip.getInputStream(ze).use { input ->
                                BinaryFormatters.readStreamBounded(input, 16 * 1024 * 1024, ze.size)
                            }
                            val mod = if (pbEntry.path.contains('/')) "${sanitizeName(pbEntry.path.substringBefore('/'))}_" else ""
                            writeUniqueText(zos, "decoded_resources/${mod}resources_pb_summary.txt", ProtoAabDecoder.decodeResourceTable(bytes))
                        }
                    }

                    analysis.entries.firstOrNull { it.path == "BundleConfig.pb" }?.let { cfgEntry ->
                        val srcZip = getZipForPath(cfgEntry.sourceApkPath)
                        val ze = srcZip?.getEntry(cfgEntry.path)
                        if (srcZip != null && ze != null) {
                            val bytes = srcZip.getInputStream(ze).use { input ->
                                BinaryFormatters.readStreamBounded(input, 4 * 1024 * 1024, ze.size)
                            }
                            writeUniqueText(zos, "decoded_resources/BundleConfig_pb.txt", ProtoAabDecoder.decodeGenericProtobuf(bytes))
                        }
                    }

                    analysis.entries.filter {
                        (it.path.startsWith("res/") || it.path.contains("/res/")) && it.path.endsWith(".xml", ignoreCase = true)
                    }.take(300).forEach { resEntry ->
                        val srcZip = getZipForPath(resEntry.sourceApkPath)
                        val ze = srcZip?.getEntry(resEntry.path)
                        if (srcZip != null && ze != null) {
                            val bytes = srcZip.getInputStream(ze).use { input ->
                                BinaryFormatters.readStreamBounded(input, 2 * 1024 * 1024, ze.size)
                            }
                            val decoded = when {
                                bytes.size >= 8 && bytes[0] == 0x03.toByte() && bytes[1] == 0x00.toByte() ->
                                    AxmlDecoder.decode(bytes).decodedXml
                                bytes.firstOrNull { it != ' '.code.toByte() && it != '\n'.code.toByte() && it != '\r'.code.toByte() } == '<'.code.toByte() ->
                                    String(bytes, Charsets.UTF_8)
                                else -> ProtoAabDecoder.decodeXmlNode(bytes) ?: String(bytes, Charsets.UTF_8)
                            }
                            val dest = "decoded_resources/${splitPrefix(resEntry.sourceSplitName)}${resEntry.path}"
                            writeUniqueText(zos, dest, decoded)
                        }
                    }
                }

                if (config.includeRawSplitApks) {
                    if (analysis.splits.isNotEmpty()) {
                        analysis.splits.forEach { split ->
                            copyUniqueFile(zos, File(split.sourcePath), "apks/${split.splitName}")
                        }
                    } else {
                        copyUniqueFile(zos, baseApk, "apks/${sanitizeName(analysis.fileName)}")
                    }
                }

                if (config.includeSigningMeta) {
                    analysis.entries.filter { it.category == EntryCategory.SIGNATURE }.forEach { entry ->
                        val rel = entry.path.removePrefix("META-INF/")
                        val destPath = "meta/${splitPrefix(entry.sourceSplitName)}$rel"
                        copyUniqueFromZip(zos, entry.sourceApkPath, entry.path, destPath)
                    }
                }

                if (config.includeGhidraScripts) {
                    writeUniqueText(
                        zos,
                        "ghidra_workspace/import_manifest.json",
                        buildImportManifestJson(analysis, config)
                    )
                    writeUniqueText(
                        zos,
                        "ghidra_workspace/ghidra_import_helper.py",
                        buildGhidraHelperScript(analysis, config)
                    )
                    writeUniqueText(
                        zos,
                        "ghidra_workspace/README_ANALYSIS.md",
                        buildReadmeMarkdown(analysis, config)
                    )
                }
            }
        } finally {
            openZips.values.forEach { zf -> runCatching { zf.close() } }
        }
        return writtenEntries
    }

    private fun buildImportManifestJson(analysis: ApkAnalysis, config: ExportConfig): String {
        val manifest = analysis.manifest
        val activeAbis = config.selectedAbis.ifEmpty { analysis.availableAbis.toSet() }
        val filteredElfs = analysis.elfFiles.filter { it.abi in activeAbis }

        return buildString {
            appendLine("{")
            appendLine("  \"projectName\": \"${jsonEsc(sanitizeName(config.projectName))}\",")
            appendLine("  \"sourcePackage\": \"${jsonEsc(analysis.fileName)}\",")
            appendLine("  \"totalPackageSizeBytes\": ${analysis.fileSizeBytes},")
            appendLine("  \"splitCount\": ${analysis.totalSplitCount},")
            appendLine("  \"baseApkSha256\": \"${analysis.sha256}\",")
            appendLine("  \"baseApkMd5\": \"${analysis.md5}\",")
            appendLine("  \"signingSchemes\": [${analysis.signingSchemes.joinToString(", ") { "\"${jsonEsc(it)}\"" }}],")
            appendLine("  \"packageName\": \"${jsonEsc(manifest?.packageName ?: "unknown")}\",")
            appendLine("  \"versionName\": \"${jsonEsc(manifest?.versionName ?: "?")}\",")
            appendLine("  \"versionCode\": \"${jsonEsc(manifest?.versionCode ?: "?")}\",")
            appendLine("  \"minSdk\": \"${jsonEsc(manifest?.minSdk ?: "?")}\",")
            appendLine("  \"targetSdk\": \"${jsonEsc(manifest?.targetSdk ?: "?")}\",")
            appendLine("  \"splits\": [")
            analysis.splits.forEachIndexed { idx, split ->
                val comma = if (idx < analysis.splits.lastIndex) "," else ""
                appendLine("    {")
                appendLine("      \"splitName\": \"${jsonEsc(split.splitName)}\",")
                appendLine("      \"sizeBytes\": ${split.fileSizeBytes},")
                appendLine("      \"entryCount\": ${split.entryCount},")
                appendLine("      \"isBase\": ${split.isBase}")
                appendLine("    }$comma")
            }
            appendLine("  ],")
            appendLine("  \"dexTargets\": [")
            analysis.dexFiles.forEachIndexed { idx, dex ->
                val comma = if (idx < analysis.dexFiles.lastIndex) "," else ""
                appendLine("    {")
                appendLine("      \"path\": \"${jsonEsc(dexExportPath(dex))}\",")
                appendLine("      \"sourceSplit\": \"${jsonEsc(dex.sourceSplitName)}\",")
                appendLine("      \"version\": \"${dex.version}\",")
                appendLine("      \"ghidraLanguageId\": \"Dalvik:LE:32:default\",")
                appendLine("      \"classCount\": ${dex.classDefCount},")
                appendLine("      \"methodCount\": ${dex.methodCount},")
                appendLine("      \"stringCount\": ${dex.stringCount}")
                appendLine("    }$comma")
            }
            appendLine("  ],")
            appendLine("  \"nativeElfTargets\": [")
            filteredElfs.forEachIndexed { idx, elf ->
                val comma = if (idx < filteredElfs.lastIndex) "," else ""
                appendLine("    {")
                appendLine("      \"path\": \"${jsonEsc(elfExportPath(elf))}\",")
                appendLine("      \"sourceSplit\": \"${jsonEsc(elf.sourceSplitName)}\",")
                appendLine("      \"abi\": \"${jsonEsc(elf.abi)}\",")
                appendLine("      \"elfClass\": \"${elf.elfClass}\",")
                appendLine("      \"machine\": \"${jsonEsc(elf.machineName)}\",")
                appendLine("      \"ghidraLanguageId\": \"${jsonEsc(elf.ghidraLanguageId)}\",")
                appendLine("      \"ghidraCompilerSpec\": \"${jsonEsc(elf.ghidraCompilerSpec)}\",")
                appendLine("      \"hasJniOnLoad\": ${elf.hasJniOnLoad},")
                appendLine("      \"jniExportsCount\": ${elf.jniExports.size}")
                appendLine("    }$comma")
            }
            appendLine("  ]")
            appendLine("}")
        }
    }

    private fun buildGhidraHelperScript(analysis: ApkAnalysis, config: ExportConfig): String {
        val pkg = analysis.manifest?.packageName ?: "unknown"
        return """
# Palometa Ghidra Workstation Post-Import Helper
# Run via Ghidra Script Manager or analyzeHeadless -postScript ghidra_import_helper.py
# Source Package: ${analysis.fileName} (${pkg})
# Pulled Splits: ${analysis.totalSplitCount}
# Base APK SHA-256: ${analysis.sha256}
#@category Palometa
#@author Palometa Mobile Workbench

import json
import os

def run():
    program = currentProgram
    if program is None:
        printerr("No active program open in Ghidra.")
        return

    println("=== Palometa Ghidra Helper ===")
    println("Program: " + program.getName())
    println("Language: " + str(program.getLanguageID()))
    println("Image Base: " + str(program.getImageBase()))

    sym_table = program.getSymbolTable()
    bm_mgr = program.getBookmarkManager()
    jni_count = 0

    for sym in sym_table.getAllSymbols(True):
        name = sym.getName()
        if name == "JNI_OnLoad" or name.startswith("Java_"):
            jni_count += 1
            addr = sym.getAddress()
            bm_mgr.setBookmark(addr, "Analysis", "Palometa_JNI", "JNI Export: " + name)
            println("Bookmarked JNI symbol: " + name + " @ " + str(addr))

    manifest_path = os.path.join(os.path.dirname(str(sourceFile)), "import_manifest.json") if "sourceFile" in globals() else ""
    if manifest_path and os.path.exists(manifest_path):
        with open(manifest_path, "r") as f:
            meta = json.load(f)
            println("Package: " + meta.get("packageName", "unknown") + " (" + str(meta.get("splitCount", 1)) + " splits)")
            println("Base APK SHA-256: " + meta.get("baseApkSha256", "unknown"))

    println("Palometa helper finished. JNI bookmarks created: " + str(jni_count))

run()
""".trimIndent()
    }

    private fun buildReadmeMarkdown(analysis: ApkAnalysis, config: ExportConfig): String {
        val previewPkg = analysis.manifest?.packageName ?: "unknown"
        val safeProj = sanitizeName(config.projectName)
        return buildString {
            appendLine("# Palometa Complete Multi-Split Workstation Bundle")
            appendLine()
            appendLine("- **Project:** `$safeProj`")
            appendLine("- **Source Package:** `${analysis.fileName}` (`$previewPkg`)")
            appendLine("- **Total Package Size:** ${BinaryFormatters.formatBytes(analysis.fileSizeBytes)} across ${analysis.totalSplitCount} APK(s)")
            appendLine("- **Base APK SHA-256:** `${analysis.sha256}`")
            appendLine("- **Signing Schemes:** ${analysis.signingSchemes.joinToString(", ")}")
            appendLine()
            appendLine("## Directory Layout")
            appendLine("- `apks/` — Complete raw `base.apk` + all installed split APKs (equivalent to `adb pull`)")
            appendLine("- `dex/` — All `classes*.dex` Dalvik executables from base & feature splits (`Dalvik:LE:32:default`)")
            appendLine("- `native/` — All `.so` ELF shared libraries from base, ABI splits, and `nativeLibraryDir`")
            appendLine("- `decoded/` — Human-readable decoded `AndroidManifest.xml` (base + splits)")
            appendLine("- `decoded_resources/` — Decoded `resources.arsc` summary & decoded binary `res/**/*.xml`")
            appendLine("- `ghidra_workspace/import_manifest.json` — Processor IDs, split map, and target metadata")
            appendLine("- `ghidra_workspace/ghidra_import_helper.py` — Ghidra script to bookmark JNI symbols")
            appendLine()
            appendLine("## Quick Desktop Import (Ghidra Headless)")
            appendLine("```bash")
            appendLine("unzip ${safeProj}_ghidra_bundle.zip -d ${safeProj}_ws && cd ${safeProj}_ws")
            analysis.dexFiles.forEach { dex ->
                appendLine("analyzeHeadless ~/ghidra_projects $safeProj -import ./${dexExportPath(dex)} -processor \"Dalvik:LE:32:default\"")
            }
            analysis.elfFiles.forEach { elf ->
                appendLine("analyzeHeadless ~/ghidra_projects $safeProj -import ./${elfExportPath(elf)} -processor \"${elf.ghidraLanguageId}\" -postScript ./ghidra_workspace/ghidra_import_helper.py")
            }
            appendLine("```")
        }
    }

    private fun sanitizeName(raw: String): String =
        raw.trim().replace(Regex("[^a-zA-Z0-9._-]"), "_").ifBlank { "palometa_export" }

    private fun jsonEsc(s: String): String =
        s.replace("\\", "\\\\").replace("\"", "\\\"")
}
