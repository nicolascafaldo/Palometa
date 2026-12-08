package com.example

import com.example.model.ApkAnalysis
import com.example.model.DexClassInfo
import com.example.model.DexFieldInfo
import com.example.model.DexMethodInfo
import com.example.model.DexSummary
import com.example.model.NotableString
import com.example.model.StringFindingCategory
import com.example.parser.ApkStringScanner
import com.example.parser.DalvikDisassembler
import com.example.parser.DexParser
import com.example.parser.DexSymbolResolver
import com.example.parser.ElfParser
import com.example.parser.LoadedApkSession
import com.example.parser.SmaliGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class PalometaParserTest {

    @Test
    fun elfParser_parsesElf64Aarch64HeaderAndSections() {
        // Minimal ELF64 LE AArch64 binary with 3 sections: NULL, .shstrtab, .text
        val shstrtab = "\u0000.shstrtab\u0000.text\u0000".toByteArray(Charsets.US_ASCII)
        val shstrtabOffset = 64
        val shoff = 128
        val totalSize = shoff + 3 * 64
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

        // e_ident
        buf.put(0x7F.toByte())
        buf.put('E'.code.toByte())
        buf.put('L'.code.toByte())
        buf.put('F'.code.toByte())
        buf.put(2.toByte()) // EI_CLASS = ELFCLASS64
        buf.put(1.toByte()) // EI_DATA = ELFDATA2LSB
        buf.put(1.toByte()) // EI_VERSION
        buf.position(16)
        buf.putShort(3.toShort()) // ET_DYN
        buf.putShort(183.toShort()) // EM_AARCH64
        buf.putInt(1) // e_version
        buf.putLong(0x1000L) // e_entry
        buf.putLong(0L) // e_phoff
        buf.putLong(shoff.toLong()) // e_shoff
        buf.putInt(0) // e_flags
        buf.putShort(64.toShort()) // e_ehsize
        buf.putShort(56.toShort()) // e_phentsize
        buf.putShort(0.toShort()) // e_phnum
        buf.putShort(64.toShort()) // e_shentsize
        buf.putShort(3.toShort()) // e_shnum
        buf.putShort(1.toShort()) // e_shstrndx

        buf.position(shstrtabOffset)
        buf.put(shstrtab)

        // Section 0: NULL (all zeros)
        // Section 1: .shstrtab (nameIdx = 1, type = 3 STRTAB)
        buf.position(shoff + 64)
        buf.putInt(1)
        buf.putInt(3)
        buf.putLong(0L)
        buf.putLong(0L)
        buf.putLong(shstrtabOffset.toLong())
        buf.putLong(shstrtab.size.toLong())

        // Section 2: .text (nameIdx = 11, type = 1 PROGBITS, flags = 6 AX)
        buf.position(shoff + 128)
        buf.putInt(11)
        buf.putInt(1)
        buf.putLong(6L)
        buf.putLong(0x2000L)
        buf.putLong(0x2000L)
        buf.putLong(256L)

        val parsed = ElfParser.parse("lib/arm64-v8a/libnative.so", buf.array())
        assertNotNull(parsed)
        assertEquals("ELF64", parsed!!.elfClass)
        assertEquals("arm64-v8a", parsed.abi)
        assertEquals("AARCH64:LE:64:v8A", parsed.ghidraLanguageId)
        assertEquals(3, parsed.sections.size)
        assertEquals(".text", parsed.sections[2].name)
        assertEquals("AX", parsed.sections[2].flags)

        val tempElf = File.createTempFile("palometa_elf_test", ".so")
        try {
            tempElf.writeBytes(buf.array())
            val fileParsed = ElfParser.parseFile("lib/arm64-v8a/libnative.so", tempElf)
            assertEquals(parsed, fileParsed)
        } finally {
            tempElf.delete()
        }
    }

    @Test
    fun dalvikDisassembler_decodesOpcodesAndResolvesSymbols() {
        // 0x12 0x10 -> const/4 v0, #1
        // 0x1A 0x00, 0x0002 -> const-string v0, str@2
        // 0x0E 0x00 -> return-void
        val dexBytes = ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN).apply {
            putShort(0x1012.toShort())
            putShort(0x001A.toShort())
            putShort(0x0002.toShort())
            putShort(0x000E.toShort())
        }.array()

        val resolver = object : DexSymbolResolver {
            override fun resolveString(index: Int) = if (index == 2) "https://api.example.com" else ""
            override fun resolveType(index: Int) = "String"
            override fun resolveField(index: Int) = "f"
            override fun resolveMethod(index: Int) = "m"
            override fun resolveSmaliType(index: Int) = "Ljava/lang/String;"
            override fun resolveSmaliField(index: Int) = "Lf;->a:I"
            override fun resolveSmaliMethod(index: Int) = "Lm;->x()V"
        }

        val insns = DalvikDisassembler.disassemble(dexBytes, 0, 4, resolver)
        assertEquals(3, insns.size)
        assertEquals("const/4", insns[0].opcode)
        assertEquals("v0, #1", insns[0].operands)
        assertEquals("const-string", insns[1].opcode)
        assertTrue(insns[1].comment.contains("https://api.example.com"))
        assertEquals("return-void", insns[2].opcode)
    }

    @Test
    fun smaliGenerator_outputsValidSmaliClassStructure() {
        val cls = DexClassInfo(
            index = 0,
            descriptor = "Lcom/palometa/Sample;",
            displayName = "com.palometa.Sample",
            packageName = "com.palometa",
            superClass = "java.lang.Object",
            superDescriptor = "Ljava/lang/Object;",
            accessFlags = "public final",
            sourceFile = "Sample.kt",
            staticFieldsCount = 1,
            instanceFieldsCount = 0,
            fields = listOf(DexFieldInfo("TAG", "Ljava/lang/String;", "private static final", true)),
            directMethods = listOf(
                DexMethodInfo(
                    methodIndex = 0,
                    name = "<init>",
                    prototype = "() -> void",
                    rawPrototype = "()V",
                    accessFlags = "public constructor",
                    isDirect = true,
                    codeOffset = 0,
                    registersSize = 1,
                    insSize = 1,
                    outsSize = 0,
                    insnsSizeWords = 0
                )
            ),
            virtualMethods = emptyList()
        )

        val smali = SmaliGenerator.generateClassSmali(cls, null)
        assertTrue(smali.contains(".class public final Lcom/palometa/Sample;"))
        assertTrue(smali.contains(".super Ljava/lang/Object;"))
        assertTrue(smali.contains(".source \"Sample.kt\""))
        assertTrue(smali.contains(".field private static final TAG:Ljava/lang/String;"))
        assertTrue(smali.contains(".method public constructor <init>()V"))
        assertTrue(smali.contains(".end method"))
    }

    @Test
    fun apkStringScanner_flagsUrlsTokensAndIpsAsPotentialLeaks() {
        val dex = DexSummary(
            entryName = "classes.dex",
            version = "035",
            fileSize = 1024,
            adler32Hex = "0x1",
            sha1Hex = "abc",
            stringCount = 4,
            typeCount = 1,
            protoCount = 1,
            fieldCount = 0,
            methodCount = 1,
            classDefCount = 1,
            classes = emptyList(),
            notableStrings = listOf(NotableString(0, "URL", "https://internal.example.org/v1")),
            sampleStrings = listOf(
                "AIzaSyDummyExampleKey1234567890abcdef",
                "192.168.10.42",
                "Regular UI label"
            )
        )

        val results = ApkStringScanner.scanAll(
            dexFiles = listOf(dex),
            manifest = null,
            nativeBuffers = emptyList(),
            assetTextBuffers = emptyList()
        )

        val categories = results.associate { it.value to it.category }
        assertEquals(StringFindingCategory.URL_ENDPOINT, categories["https://internal.example.org/v1"])
        assertEquals(StringFindingCategory.API_KEY_TOKEN, categories["AIzaSyDummyExampleKey1234567890abcdef"])
        assertEquals(StringFindingCategory.IP_ADDRESS, categories["192.168.10.42"])
        assertEquals(StringFindingCategory.PRINTABLE, categories["Regular UI label"])
    }

    @Test
    fun apkStringScanner_collectorPreservesLeaksAfterGenericBudgetFills() {
        val collector = ApkStringScanner.Collector(maxTotalStrings = 10)
        for (i in 0 until 25) {
            collector.record("generic_ui_label_$i", "classes.dex")
        }
        val nativePayload = "noise\u0000https://secret.palometa.example/api\u0000more\u0000"
            .toByteArray(Charsets.US_ASCII)
        collector.scanNativeBinary("lib/arm64-v8a/libprobe.so", nativePayload)

        val results = collector.buildResults()
        assertTrue(results.size <= 10)
        assertTrue(results.any { it.value == "https://secret.palometa.example/api" })
    }

    @Test
    fun loadedApkSession_lazilyLoadsDexForDisassemblyAndSmali() {
        val dexBytes = buildMinimalDexWithMethod()
        val tempApk = File.createTempFile("palometa_lazy_test", ".apk")
        try {
            ZipOutputStream(tempApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()
            }

            val summary = DexParser.parseSummary("classes.dex", dexBytes)
            assertNotNull(summary)
            assertEquals(1, summary!!.classes.size)
            val cls = summary.classes.first()
            val method = cls.directMethods.first()

            val analysis = ApkAnalysis(
                fileName = "test.apk",
                cachedApkPath = tempApk.absolutePath,
                fileSizeBytes = tempApk.length(),
                sha256 = "00",
                md5 = "00",
                signingSchemes = listOf("Unsigned"),
                entries = emptyList(),
                manifest = null,
                dexFiles = listOf(summary.copy(sampleStrings = emptyList())),
                elfFiles = emptyList(),
                printableStrings = emptyList(),
                analysisDurationMs = 1L
            )

            // No pre-seeded dexHandles: LoadedApkSession must lazily open classes.dex from tempApk
            val session = LoadedApkSession(analysis)
            val insns = session.disassembleMethod("classes.dex", method)
            assertEquals(2, insns.size)
            assertEquals("const/4", insns[0].opcode)
            assertEquals("v0, #1", insns[0].operands)
            assertEquals("return-void", insns[1].opcode)

            val smali = session.generateClassSmali("classes.dex", cls)
            assertTrue(smali.contains(".class public Lcom/example/Demo;"))
            assertTrue(smali.contains("const/4 v0, 0x1"))
            assertTrue(smali.contains("return-void"))
        } finally {
            tempApk.delete()
        }
    }

    @Test
    fun dexParser_parseIndexOnlyAndDecompileClassToJavaAndSmali() {
        val dexBytes = buildMinimalDexWithMethod()
        val tempApk = File.createTempFile("palometa_java_decompile", ".apk")
        try {
            ZipOutputStream(tempApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()
            }

            val indexed = DexParser.parseIndexOnly(
                entryName = "classes.dex",
                bytes = dexBytes,
                sourceSplitName = "base.apk",
                sourceApkPath = tempApk.absolutePath
            )
            assertNotNull(indexed)
            val cls = indexed!!.classes.first()
            assertEquals(false, cls.detailsLoaded)
            assertEquals(1, cls.totalMethods)

            val analysis = ApkAnalysis(
                fileName = "test.apk",
                cachedApkPath = tempApk.absolutePath,
                fileSizeBytes = tempApk.length(),
                sha256 = "00",
                md5 = "00",
                signingSchemes = listOf("Unsigned"),
                entries = emptyList(),
                manifest = null,
                dexFiles = listOf(indexed),
                elfFiles = emptyList(),
                printableStrings = emptyList(),
                analysisDurationMs = 1L
            )
            val session = LoadedApkSession(analysis)
            val (hydrated, javaSrc, smaliSrc) = session.loadClassBreakdown(indexed.dexKey, cls)
            assertTrue(hydrated.detailsLoaded)
            assertEquals(1, hydrated.directMethods.size)
            assertTrue(javaSrc.contains("public class Demo"))
            assertTrue(javaSrc.contains("void run()"))
            assertTrue(javaSrc.contains("int v0 = 1;"))
            assertTrue(smaliSrc.contains(".class public Lcom/example/Demo;"))
        } finally {
            tempApk.delete()
        }
    }

    @Test
    fun nativeDisassembler_decodesArm64AndLiftsToPseudoC() {
        // stp x29, x30, [sp, #-16]! ; movz x0, #42 ; ret
        val codeBytes = ByteBuffer.allocate(12).order(ByteOrder.LITTLE_ENDIAN).apply {
            putInt(0xA9BF7BFD.toInt())
            putInt(0xD2800540.toInt())
            putInt(0xD65F03C0.toInt())
        }.array()

        val insns = com.example.parser.NativeDisassembler.disassembleArm64(codeBytes, 0x1000L)
        assertEquals(3, insns.size)
        assertEquals("stp", insns[0].mnemonic)
        assertEquals("movz", insns[1].mnemonic)
        assertEquals("ret", insns[2].mnemonic)

        val dummyElf = com.example.model.ElfAnalysis(
            entryPath = "lib/arm64-v8a/libdemo.so",
            fileName = "libdemo.so",
            abi = "arm64-v8a",
            fileSize = 1024L,
            elfClass = "ELF64",
            endianness = "Little Endian",
            machineName = "AArch64 (ARM64)",
            ghidraLanguageId = "AARCH64:LE:64:v8A",
            ghidraCompilerSpec = "default",
            elfType = "ET_DYN",
            entryPointHex = "0x1000",
            programHeadersCount = 0,
            sections = emptyList(),
            dynamicSymbols = emptyList(),
            jniExports = listOf("JNI_OnLoad"),
            hasJniOnLoad = true
        )
        val sym = com.example.model.ElfSymbolInfo(
            name = "JNI_OnLoad",
            binding = "GLOBAL",
            type = "FUNC",
            isExported = true,
            isJni = true,
            valueHex = "0x1000",
            vaddr = 0x1000L,
            sizeBytes = 12L,
            fileOffset = 0x1000L,
            sectionName = ".text"
        )
        val decomp = com.example.parser.NativeDisassembler.decompileFunction(dummyElf, sym, codeBytes)
        assertTrue(decomp.pseudoC.contains("jint JNI_OnLoad"))
        assertTrue(decomp.pseudoC.contains("0x2a"))
        assertTrue(decomp.pseudoC.contains("return"))
    }

    @Test
    fun arscDecoder_decodesResourceTableStringPool() {
        val sampleStr = "res/layout/main.xml"
        val utf8 = sampleStr.toByteArray(Charsets.UTF_8)
        val strDataLen = 2 + utf8.size + 1
        val poolHeaderSize = 28
        val stringsStart = poolHeaderSize + 4 // 1 offset entry
        val poolChunkSize = ((stringsStart + strDataLen + 3) / 4) * 4
        val totalSize = 12 + poolChunkSize

        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        // RES_TABLE_TYPE header
        buf.putShort(0x0002.toShort())
        buf.putShort(12.toShort())
        buf.putInt(totalSize)
        buf.putInt(1) // packageCount

        // RES_STRING_POOL_TYPE chunk
        buf.putShort(0x0001.toShort())
        buf.putShort(poolHeaderSize.toShort())
        buf.putInt(poolChunkSize)
        buf.putInt(1) // stringCount
        buf.putInt(0) // styleCount
        buf.putInt(1 shl 8) // UTF8_FLAG
        buf.putInt(stringsStart)
        buf.putInt(0) // stylesStart
        buf.putInt(0) // offset[0] = 0
        buf.put(sampleStr.length.toByte())
        buf.put(utf8.size.toByte())
        buf.put(utf8)
        buf.put(0.toByte())

        val summary = com.example.parser.ArscDecoder.decodeSummary(buf.array())
        assertTrue(summary.contains("Android Resource Table"))
        assertTrue(summary.contains("res/layout/main.xml"))
    }

    @Test
    fun multiSplitPackageParser_pullsAllSplitsAndExportsFullGhidraBundle() {
        val tempDir = File.createTempFile("palometa_splits_", "").apply {
            delete()
            mkdirs()
        }
        try {
            val dexBytes = buildMinimalDexWithMethod()
            val elfBytes = buildMinimalElf64Bytes()

            val baseApk = File(tempDir, "base.apk")
            ZipOutputStream(baseApk.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()
            }

            val abiSplit = File(tempDir, "split_config.arm64_v8a.apk")
            ZipOutputStream(abiSplit.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("lib/arm64-v8a/libengine.so"))
                zos.write(elfBytes)
                zos.closeEntry()
            }

            val featureSplit = File(tempDir, "split_feature_chat.apk")
            ZipOutputStream(featureSplit.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()
            }

            val scratch = File(tempDir, "scratch").apply { mkdirs() }
            val session = com.example.parser.ApkArchiveParser.parsePackageFilesForTest(
                apkFiles = listOf(baseApk, abiSplit, featureSplit),
                displayName = "com.example.multi (3 APKs)",
                scratchDir = scratch
            )

            assertEquals(3, session.analysis.splits.size)
            assertEquals(2, session.analysis.dexFiles.size)
            assertEquals(1, session.analysis.elfFiles.size)
            assertEquals("split_config.arm64_v8a.apk", session.analysis.elfFiles.first().sourceSplitName)
            assertTrue(session.analysis.dexFiles.any { it.sourceSplitName == "split_feature_chat.apk" })

            val zipOut = ByteArrayOutputStream()
            val exportConfig = com.example.model.ExportConfig(
                projectName = "multi_test",
                includeDex = true,
                includeNativeLibs = true,
                includeDecodedManifest = false,
                includeDecodedResources = false,
                includeRawSplitApks = true,
                includeSigningMeta = false,
                includeGhidraScripts = true
            )
            val info = com.example.export.WorkstationExporter.exportToStream(
                analysis = session.analysis,
                config = exportConfig,
                outputStream = zipOut,
                targetName = "multi_test_ghidra_bundle.zip"
            )
            assertTrue(info.entryCount >= 8)

            val outZipFile = File(tempDir, "out_bundle.zip").apply { writeBytes(zipOut.toByteArray()) }
            java.util.zip.ZipFile(outZipFile).use { zf ->
                assertNotNull(zf.getEntry("dex/classes.dex"))
                assertNotNull(zf.getEntry("dex/split_feature_chat_classes.dex"))
                assertNotNull(zf.getEntry("native/arm64-v8a/libengine.so"))
                assertNotNull(zf.getEntry("apks/base.apk"))
                assertNotNull(zf.getEntry("apks/split_config.arm64_v8a.apk"))
                assertNotNull(zf.getEntry("apks/split_feature_chat.apk"))
                assertNotNull(zf.getEntry("ghidra_workspace/import_manifest.json"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    @Test
    fun aabArchive_decodesProtoManifestResourcesDexAndNativeSo() {
        val tempDir = File.createTempFile("palometa_aab_", "").apply {
            delete()
            mkdirs()
        }
        try {
            val dexBytes = buildMinimalDexWithMethod()
            val elfBytes = buildMinimalElf64Bytes()
            val protoManifest = buildMinimalProtoManifest("app.palometa.bundle", "42", "5.1")
            val protoResources = buildMinimalProtoResourceTable("app.palometa.bundle", "string", "app_name")
            val bundleConfig = pbString(1, "bundletool-1.17.0")

            val aabFile = File(tempDir, "app-release.aab")
            ZipOutputStream(aabFile.outputStream()).use { zos ->
                zos.putNextEntry(ZipEntry("BundleConfig.pb"))
                zos.write(bundleConfig)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("base/manifest/AndroidManifest.xml"))
                zos.write(protoManifest)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("base/resources.pb"))
                zos.write(protoResources)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("base/dex/classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("base/lib/arm64-v8a/libbundlecore.so"))
                zos.write(elfBytes)
                zos.closeEntry()

                zos.putNextEntry(ZipEntry("feature_pay/dex/classes.dex"))
                zos.write(dexBytes)
                zos.closeEntry()
            }

            val scratch = File(tempDir, "scratch").apply { mkdirs() }
            val session = com.example.parser.ApkArchiveParser.parsePackageFilesForTest(
                apkFiles = listOf(aabFile),
                displayName = "app-release.aab",
                scratchDir = scratch
            )

            val analysis = session.analysis
            assertNotNull(analysis.manifest)
            assertEquals("app.palometa.bundle", analysis.manifest!!.packageName)
            assertEquals("42", analysis.manifest!!.versionCode)
            assertEquals("5.1", analysis.manifest!!.versionName)
            assertTrue(analysis.manifest!!.permissions.contains("android.permission.INTERNET"))
            assertTrue(analysis.manifest!!.decodedXml.contains("<manifest"))

            assertEquals(2, analysis.dexFiles.size)
            assertTrue(analysis.dexFiles.any { it.displayLabel == "base/classes.dex" })
            assertTrue(analysis.dexFiles.any { it.displayLabel == "feature_pay/classes.dex" })

            // Decompile class from base/dex/classes.dex inside the .aab
            val baseDex = analysis.dexFiles.first { it.entryName == "base/dex/classes.dex" }
            val (_, javaSrc, smaliSrc) = session.loadClassBreakdown(baseDex.dexKey, baseDex.classes.first())
            assertTrue(javaSrc.contains("public class Demo"))
            assertTrue(smaliSrc.contains(".class public Lcom/example/Demo;"))

            // Native .so ABI extracted correctly from base/lib/arm64-v8a/...
            assertEquals(1, analysis.elfFiles.size)
            assertEquals("arm64-v8a", analysis.elfFiles.first().abi)
            assertEquals("libbundlecore.so", analysis.elfFiles.first().fileName)

            // Decode resources.pb & BundleConfig.pb on tap
            val resPbEntry = analysis.entries.first { it.path == "base/resources.pb" }
            val decodedRes = session.readDecodedEntry(resPbEntry)
            assertTrue(decodedRes.decodedText!!.contains("app.palometa.bundle"))
            assertTrue(decodedRes.decodedText!!.contains("@string/app_name"))

            val cfgEntry = analysis.entries.first { it.path == "BundleConfig.pb" }
            val decodedCfg = session.readDecodedEntry(cfgEntry)
            assertTrue(decodedCfg.decodedText!!.contains("bundletool-1.17.0"))

            // Export full Ghidra bundle from .aab
            val zipOut = ByteArrayOutputStream()
            com.example.export.WorkstationExporter.exportToStream(
                analysis = analysis,
                config = com.example.model.ExportConfig(projectName = "aab_test"),
                outputStream = zipOut,
                targetName = "aab_test_ghidra_bundle.zip"
            )
            val outZip = File(tempDir, "aab_out.zip").apply { writeBytes(zipOut.toByteArray()) }
            java.util.zip.ZipFile(outZip).use { zf ->
                assertNotNull(zf.getEntry("dex/classes.dex"))
                assertNotNull(zf.getEntry("dex/feature_pay_classes.dex"))
                assertNotNull(zf.getEntry("native/arm64-v8a/libbundlecore.so"))
                assertNotNull(zf.getEntry("decoded/AndroidManifest.xml"))
                assertNotNull(zf.getEntry("decoded_resources/base_resources_pb_summary.txt"))
                assertNotNull(zf.getEntry("decoded_resources/BundleConfig_pb.txt"))
            }
        } finally {
            tempDir.deleteRecursively()
        }
    }

    private fun pbVarint(value: Int): ByteArray {
        val out = ByteArrayOutputStream()
        var v = value
        while ((v and 0x7F.inv()) != 0) {
            out.write((v and 0x7F) or 0x80)
            v = v ushr 7
        }
        out.write(v and 0x7F)
        return out.toByteArray()
    }

    private fun pbBytes(fieldNum: Int, payload: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(pbVarint((fieldNum shl 3) or 2))
        out.write(pbVarint(payload.size))
        out.write(payload)
        return out.toByteArray()
    }

    private fun pbString(fieldNum: Int, value: String): ByteArray =
        pbBytes(fieldNum, value.toByteArray(Charsets.UTF_8))

    private fun pbVarintField(fieldNum: Int, value: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(pbVarint((fieldNum shl 3) or 0))
        out.write(pbVarint(value))
        return out.toByteArray()
    }

    private fun concatBytes(vararg chunks: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        chunks.forEach { out.write(it) }
        return out.toByteArray()
    }

    private fun buildMinimalProtoManifest(pkg: String, versionCode: String, versionName: String): ByteArray {
        val androidNs = "http://schemas.android.com/apk/res/android"
        val nsDecl = concatBytes(pbString(1, "android"), pbString(2, androidNs))
        val attrPkg = concatBytes(pbString(2, "package"), pbString(3, pkg))
        val attrVerCode = concatBytes(pbString(1, androidNs), pbString(2, "versionCode"), pbString(3, versionCode))
        val attrVerName = concatBytes(pbString(1, androidNs), pbString(2, "versionName"), pbString(3, versionName))
        val permAttr = concatBytes(pbString(1, androidNs), pbString(2, "name"), pbString(3, "android.permission.INTERNET"))
        val permEl = concatBytes(pbString(3, "uses-permission"), pbBytes(4, permAttr))
        val permNode = pbBytes(1, permEl)
        val manifestEl = concatBytes(
            pbBytes(1, nsDecl),
            pbString(3, "manifest"),
            pbBytes(4, attrPkg),
            pbBytes(4, attrVerCode),
            pbBytes(4, attrVerName),
            pbBytes(5, permNode)
        )
        return pbBytes(1, manifestEl)
    }

    private fun buildMinimalProtoResourceTable(pkg: String, typeName: String, entryName: String): ByteArray {
        val entry = concatBytes(pbBytes(1, pbVarintField(1, 0)), pbString(2, entryName))
        val type = concatBytes(pbBytes(1, pbVarintField(1, 1)), pbString(2, typeName), pbBytes(3, entry))
        val pkgMsg = concatBytes(pbBytes(1, pbVarintField(1, 0x7F)), pbString(2, pkg), pbBytes(3, type))
        return pbBytes(2, pkgMsg)
    }

    private fun buildMinimalElf64Bytes(): ByteArray {
        val shstrtab = "\u0000.shstrtab\u0000.text\u0000".toByteArray(Charsets.US_ASCII)
        val shstrtabOffset = 64
        val shoff = 128
        val totalSize = shoff + 3 * 64
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)
        buf.put(0x7F.toByte()).put('E'.code.toByte()).put('L'.code.toByte()).put('F'.code.toByte())
        buf.put(2.toByte()).put(1.toByte()).put(1.toByte())
        buf.position(16)
        buf.putShort(3.toShort()).putShort(183.toShort()).putInt(1)
        buf.putLong(0x1000L).putLong(0L).putLong(shoff.toLong()).putInt(0)
        buf.putShort(64.toShort()).putShort(56.toShort()).putShort(0.toShort())
        buf.putShort(64.toShort()).putShort(3.toShort()).putShort(1.toShort())
        buf.position(shstrtabOffset)
        buf.put(shstrtab)
        buf.position(shoff + 64)
        buf.putInt(1).putInt(3).putLong(0L).putLong(0L).putLong(shstrtabOffset.toLong()).putLong(shstrtab.size.toLong())
        buf.position(shoff + 128)
        buf.putInt(11).putInt(1).putLong(6L).putLong(0x2000L).putLong(0x2000L).putLong(256L)
        return buf.array()
    }

    private fun buildMinimalDexWithMethod(): ByteArray {
        // Minimal valid DEX 035 with 3 strings, 2 types, 1 proto, 1 method, 1 classDef, 1 classData, 1 codeItem
        val strings = listOf("Lcom/example/Demo;", "V", "run")
        val stringDataOut = ByteArrayOutputStream()
        val stringDataBase = 0x200
        val stringOffsets = IntArray(strings.size)
        strings.forEachIndexed { idx, s ->
            stringOffsets[idx] = stringDataBase + stringDataOut.size()
            val raw = s.toByteArray(Charsets.UTF_8)
            stringDataOut.write(s.length)
            stringDataOut.write(raw)
            stringDataOut.write(0)
        }

        val codeOff = 0x280
        val classDataOff = 0x2A0
        val totalSize = 0x300
        val buf = ByteBuffer.allocate(totalSize).order(ByteOrder.LITTLE_ENDIAN)

        // Header (112 bytes)
        buf.put("dex\n035\u0000".toByteArray(Charsets.US_ASCII))
        buf.position(32)
        buf.putInt(totalSize) // file_size
        buf.putInt(112) // header_size
        buf.putInt(0x12345678) // endian_tag

        val stringIdsOff = 112
        val typeIdsOff = stringIdsOff + 3 * 4 // 124
        val protoIdsOff = typeIdsOff + 2 * 4 // 132
        val methodIdsOff = protoIdsOff + 1 * 12 // 144
        val classDefsOff = methodIdsOff + 1 * 8 // 152

        buf.position(56)
        buf.putInt(strings.size).putInt(stringIdsOff)
        buf.putInt(2).putInt(typeIdsOff)
        buf.putInt(1).putInt(protoIdsOff)
        buf.putInt(0).putInt(0) // field_ids
        buf.putInt(1).putInt(methodIdsOff)
        buf.putInt(1).putInt(classDefsOff)

        // string_ids
        buf.position(stringIdsOff)
        stringOffsets.forEach { buf.putInt(it) }

        // type_ids: type[0] = str[0] (Lcom/example/Demo;), type[1] = str[1] (V)
        buf.position(typeIdsOff)
        buf.putInt(0)
        buf.putInt(1)

        // proto_ids: proto[0] -> shorty=1, return=1 (V), parameters_off=0
        buf.position(protoIdsOff)
        buf.putInt(1)
        buf.putInt(1)
        buf.putInt(0)

        // method_ids: method[0] -> class_idx=0, proto_idx=0, name_idx=2 ("run")
        buf.position(methodIdsOff)
        buf.putShort(0.toShort())
        buf.putShort(0.toShort())
        buf.putInt(2)

        // class_defs: class[0]
        buf.position(classDefsOff)
        buf.putInt(0) // class_idx
        buf.putInt(1) // ACC_PUBLIC
        buf.putInt(-1) // superclass_idx = NO_INDEX
        buf.putInt(0) // interfaces_off
        buf.putInt(-1) // source_file_idx = NO_INDEX
        buf.putInt(0) // annotations_off
        buf.putInt(classDataOff) // class_data_off
        buf.putInt(0) // static_values_off

        // string data
        buf.position(stringDataBase)
        buf.put(stringDataOut.toByteArray())

        // code_item at codeOff: registers=1, ins=0, outs=0, tries=0, debug=0, insns_size=2 words
        buf.position(codeOff)
        buf.putShort(1.toShort())
        buf.putShort(0.toShort())
        buf.putShort(0.toShort())
        buf.putShort(0.toShort())
        buf.putInt(0)
        buf.putInt(2) // insns_size
        buf.putShort(0x1012.toShort()) // const/4 v0, #1
        buf.putShort(0x000E.toShort()) // return-void

        // class_data_item at classDataOff: 0 static, 0 instance, 1 direct method, 0 virtual
        buf.position(classDataOff)
        buf.put(0)
        buf.put(0)
        buf.put(1)
        buf.put(0)
        // method_idx_diff = 0, access_flags = 1 (public), code_off (uleb128 for 0x280 = 0x80, 0x05)
        buf.put(0)
        buf.put(1)
        buf.put((codeOff and 0x7F or 0x80).toByte())
        buf.put((codeOff ushr 7).toByte())

        return buf.array()
    }
}
