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
