package com.example.parser

import com.example.model.ManifestAnalysis
import com.example.model.ManifestComponent
import java.util.Locale

/**
 * Zero-dependency Protocol Buffer decoder for Android App Bundle (.aab) artifacts:
 * - Protobuf XML nodes (`<module>/manifest/AndroidManifest.xml` & `<module>/res/**/*.xml`)
 * - Compiled resource tables (`<module>/resources.pb`)
 * - Generic `.pb` metadata (`BundleConfig.pb`, `native.pb`, `assets.pb`, `dependencies.pb`)
 */
object ProtoAabDecoder {

    private class ProtoReader(
        private val data: ByteArray,
        private var pos: Int = 0,
        private val end: Int = data.size
    ) {
        fun hasRemaining(): Boolean = pos < end

        fun readVarint(): Long {
            var result = 0L
            var shift = 0
            while (pos < end && shift < 64) {
                val b = data[pos++].toInt() and 0xFF
                result = result or ((b and 0x7F).toLong() shl shift)
                if ((b and 0x80) == 0) return result
                shift += 7
            }
            return result
        }

        fun readFixed32(): Int {
            if (pos + 4 > end) {
                pos = end
                return 0
            }
            val v = (data[pos].toInt() and 0xFF) or
                ((data[pos + 1].toInt() and 0xFF) shl 8) or
                ((data[pos + 2].toInt() and 0xFF) shl 16) or
                ((data[pos + 3].toInt() and 0xFF) shl 24)
            pos += 4
            return v
        }

        fun readFixed64(): Long {
            val lo = readFixed32().toLong() and 0xFFFFFFFFL
            val hi = readFixed32().toLong() and 0xFFFFFFFFL
            return lo or (hi shl 32)
        }

        fun readLengthSlice(): IntRange? {
            val len = readVarint().toInt()
            if (len < 0 || pos + len > end) {
                pos = end
                return null
            }
            val start = pos
            pos += len
            return start until pos
        }

        fun readString(): String {
            val slice = readLengthSlice() ?: return ""
            return String(data, slice.first, slice.last - slice.first + 1, Charsets.UTF_8)
        }

        fun skipField(wireType: Int): Boolean {
            when (wireType) {
                0 -> readVarint()
                1 -> pos = minOf(pos + 8, end)
                2 -> readLengthSlice() ?: return false
                5 -> pos = minOf(pos + 4, end)
                else -> {
                    pos = end
                    return false
                }
            }
            return true
        }
    }

    private data class PbXmlNamespace(val prefix: String, val uri: String)
    private data class PbXmlAttribute(val namespaceUri: String, val name: String, val value: String)
    private data class PbXmlElement(
        val namespaces: List<PbXmlNamespace>,
        val namespaceUri: String,
        val name: String,
        val attributes: List<PbXmlAttribute>,
        val children: List<PbXmlNode>
    )
    private data class PbXmlNode(val element: PbXmlElement? = null, val text: String? = null)

    fun decodeManifest(bytes: ByteArray): ManifestAnalysis {
        val root = parseXmlNode(bytes, 0, bytes.size, depth = 0)?.element
        if (root == null) {
            return ManifestAnalysis(
                decodedXml = "<!-- Unable to decode protobuf AndroidManifest.xml (${bytes.size} bytes) -->",
                packageName = "unknown",
                versionCode = "?",
                versionName = "?",
                minSdk = "?",
                targetSdk = "?",
                debuggable = false,
                allowBackup = null,
                usesCleartextTraffic = null,
                permissions = emptyList(),
                components = emptyList()
            )
        }

        val xmlBuilder = StringBuilder(4096)
        xmlBuilder.appendLine("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
        renderElement(root, 0, emptyMap(), xmlBuilder)

        var packageName = "unknown"
        var versionCode = "?"
        var versionName = "?"
        var minSdk = "?"
        var targetSdk = "?"
        var debuggable = false
        var allowBackup: Boolean? = null
        var usesCleartextTraffic: Boolean? = null
        val permissions = LinkedHashSet<String>()
        val components = mutableListOf<ManifestComponent>()

        fun walk(el: PbXmlElement) {
            fun attr(name: String): String? = el.attributes.firstOrNull { it.name == name }?.value
            when (el.name) {
                "manifest" -> {
                    attr("package")?.takeIf { it.isNotBlank() }?.let { packageName = it }
                    attr("versionCode")?.takeIf { it.isNotBlank() }?.let { versionCode = it }
                    attr("versionName")?.takeIf { it.isNotBlank() }?.let { versionName = it }
                }
                "uses-sdk" -> {
                    attr("minSdkVersion")?.takeIf { it.isNotBlank() }?.let { minSdk = it }
                    attr("targetSdkVersion")?.takeIf { it.isNotBlank() }?.let { targetSdk = it }
                }
                "uses-permission", "uses-permission-sdk-23" -> {
                    attr("name")?.takeIf { it.isNotBlank() }?.let { permissions.add(it) }
                }
                "application" -> {
                    attr("debuggable")?.let { debuggable = it.equals("true", ignoreCase = true) || it == "1" }
                    attr("allowBackup")?.let { allowBackup = it.equals("true", ignoreCase = true) || it == "1" }
                    attr("usesCleartextTraffic")?.let {
                        usesCleartextTraffic = it.equals("true", ignoreCase = true) || it == "1"
                    }
                }
                "activity", "activity-alias", "service", "receiver", "provider" -> {
                    val compName = attr("name") ?: "(unnamed)"
                    val exp = attr("exported")?.let { it.equals("true", ignoreCase = true) || it == "1" }
                    components.add(ManifestComponent(el.name, compName, exp))
                }
            }
            el.children.forEach { child -> child.element?.let { walk(it) } }
        }
        walk(root)

        return ManifestAnalysis(
            decodedXml = xmlBuilder.toString(),
            packageName = packageName,
            versionCode = versionCode,
            versionName = versionName,
            minSdk = minSdk,
            targetSdk = targetSdk,
            debuggable = debuggable,
            allowBackup = allowBackup,
            usesCleartextTraffic = usesCleartextTraffic,
            permissions = permissions.toList(),
            components = components
        )
    }

    fun decodeXmlNode(bytes: ByteArray): String? {
        val root = parseXmlNode(bytes, 0, bytes.size, depth = 0)?.element ?: return null
        if (root.name.isBlank()) return null
        val sb = StringBuilder(2048)
        sb.appendLine("<?xml version=\"1.0\" encoding=\"utf-8\"?>")
        renderElement(root, 0, emptyMap(), sb)
        return sb.toString()
    }

    fun decodeResourceTable(bytes: ByteArray, maxEntriesPerType: Int = 80): String {
        val reader = ProtoReader(bytes, 0, bytes.size)
        val sb = StringBuilder(4096)
        sb.appendLine("# Android App Bundle Resource Table (resources.pb)")
        sb.appendLine("size_bytes = ${bytes.size}")
        sb.appendLine()

        var packageCount = 0
        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag == 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7

            if (fieldNum == 2 && wireType == 2) {
                val slice = reader.readLengthSlice() ?: break
                packageCount++
                appendResourcePackage(bytes, slice.first, slice.last + 1, maxEntriesPerType, sb)
            } else {
                if (!reader.skipField(wireType)) break
            }
        }

        if (packageCount == 0) {
            sb.appendLine("<!-- No ResourceTable packages decoded; falling back to generic protobuf view -->")
            sb.appendLine(decodeGenericProtobuf(bytes, maxDepth = 4, maxLines = 250))
        }
        return sb.toString()
    }

    private fun appendResourcePackage(
        bytes: ByteArray,
        start: Int,
        end: Int,
        maxEntriesPerType: Int,
        sb: StringBuilder
    ) {
        val reader = ProtoReader(bytes, start, end)
        var pkgId = 0
        var pkgName = ""
        val types = mutableListOf<Triple<String, Int, List<String>>>()

        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag == 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 1 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: break
                    pkgId = readNestedUint32Field1(bytes, s.first, s.last + 1)
                }
                fieldNum == 2 && wireType == 2 -> {
                    pkgName = reader.readString()
                }
                fieldNum == 3 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: break
                    types.add(parseResourceType(bytes, s.first, s.last + 1, maxEntriesPerType))
                }
                else -> if (!reader.skipField(wireType)) break
            }
        }

        sb.appendLine("## Package 0x${String.format(Locale.US, "%02X", pkgId)}: ${pkgName.ifBlank { "(unnamed)" }}")
        sb.appendLine("Resource Types (${types.size}): ${types.joinToString(", ") { "${it.first}(${it.second})" }}")
        sb.appendLine()
        for ((typeName, totalEntries, sampleNames) in types) {
            sb.appendLine("### @$typeName ($totalEntries entries)")
            sampleNames.forEach { name ->
                sb.appendLine("  @$typeName/$name")
            }
            if (totalEntries > sampleNames.size) {
                sb.appendLine("  // ... +${totalEntries - sampleNames.size} more")
            }
            sb.appendLine()
        }
    }

    private fun parseResourceType(
        bytes: ByteArray,
        start: Int,
        end: Int,
        maxEntries: Int
    ): Triple<String, Int, List<String>> {
        val reader = ProtoReader(bytes, start, end)
        var typeName = "unknown"
        var totalEntries = 0
        val names = mutableListOf<String>()

        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag == 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 2 && wireType == 2 -> typeName = reader.readString()
                fieldNum == 3 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: break
                    totalEntries++
                    if (names.size < maxEntries) {
                        val entryName = readNestedStringField(bytes, s.first, s.last + 1, targetField = 2)
                        if (entryName.isNotBlank()) names.add(entryName)
                    }
                }
                else -> if (!reader.skipField(wireType)) break
            }
        }
        return Triple(typeName, totalEntries, names)
    }

    fun decodeGenericProtobuf(bytes: ByteArray, maxDepth: Int = 5, maxLines: Int = 350): String {
        val sb = StringBuilder(2048)
        sb.appendLine("# Protobuf Wire Inspection (${bytes.size} bytes)")
        val lines = intArrayOf(0)
        dumpProtoRange(bytes, 0, bytes.size, 0, maxDepth, maxLines, lines, sb)
        if (lines[0] >= maxLines) {
            sb.appendLine("// ... truncated at $maxLines lines")
        }
        return sb.toString()
    }

    private fun dumpProtoRange(
        bytes: ByteArray,
        start: Int,
        end: Int,
        depth: Int,
        maxDepth: Int,
        maxLines: Int,
        lineCounter: IntArray,
        sb: StringBuilder
    ) {
        val reader = ProtoReader(bytes, start, end)
        val indent = "  ".repeat(depth)
        while (reader.hasRemaining() && lineCounter[0] < maxLines) {
            val tag = reader.readVarint()
            if (tag <= 0L) break
            val fieldNum = (tag ushr 3).toInt()
            val wireType = (tag and 0x7L).toInt()
            if (fieldNum <= 0 || fieldNum > 100_000) break

            when (wireType) {
                0 -> {
                    val v = reader.readVarint()
                    sb.appendLine("${indent}field_$fieldNum: $v (0x${v.toString(16)})")
                    lineCounter[0]++
                }
                1 -> {
                    val v = reader.readFixed64()
                    sb.appendLine("${indent}field_$fieldNum: 0x${String.format(Locale.US, "%016X", v)}")
                    lineCounter[0]++
                }
                2 -> {
                    val slice = reader.readLengthSlice() ?: break
                    val sliceLen = slice.last - slice.first + 1
                    if (sliceLen == 0) {
                        sb.appendLine("${indent}field_$fieldNum: \"\"")
                        lineCounter[0]++
                    } else if (looksPrintableUtf8(bytes, slice.first, sliceLen)) {
                        val str = String(bytes, slice.first, sliceLen, Charsets.UTF_8)
                            .replace("\n", "\\n")
                            .take(240)
                        sb.appendLine("${indent}field_$fieldNum: \"$str\"")
                        lineCounter[0]++
                    } else if (depth < maxDepth && looksLikeProtoMessage(bytes, slice.first, slice.last + 1)) {
                        sb.appendLine("${indent}field_$fieldNum {")
                        lineCounter[0]++
                        dumpProtoRange(bytes, slice.first, slice.last + 1, depth + 1, maxDepth, maxLines, lineCounter, sb)
                        sb.appendLine("$indent}")
                        lineCounter[0]++
                    } else {
                        sb.appendLine("${indent}field_$fieldNum: <$sliceLen bytes>")
                        lineCounter[0]++
                    }
                }
                5 -> {
                    val v = reader.readFixed32()
                    sb.appendLine("${indent}field_$fieldNum: 0x${String.format(Locale.US, "%08X", v)}")
                    lineCounter[0]++
                }
                else -> break
            }
        }
    }

    private fun parseXmlNode(bytes: ByteArray, start: Int, end: Int, depth: Int): PbXmlNode? {
        if (depth > 48 || start >= end) return null
        val reader = ProtoReader(bytes, start, end)
        var element: PbXmlElement? = null
        var text: String? = null

        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) return null
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 1 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: return null
                    element = parseXmlElement(bytes, s.first, s.last + 1, depth + 1)
                }
                fieldNum == 2 && wireType == 2 -> {
                    text = reader.readString()
                }
                else -> if (!reader.skipField(wireType)) return null
            }
        }
        return if (element != null || text != null) PbXmlNode(element, text) else null
    }

    private fun parseXmlElement(bytes: ByteArray, start: Int, end: Int, depth: Int): PbXmlElement? {
        val reader = ProtoReader(bytes, start, end)
        val namespaces = mutableListOf<PbXmlNamespace>()
        var namespaceUri = ""
        var name = ""
        val attributes = mutableListOf<PbXmlAttribute>()
        val children = mutableListOf<PbXmlNode>()

        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 1 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: break
                    parseXmlNamespace(bytes, s.first, s.last + 1)?.let { namespaces.add(it) }
                }
                fieldNum == 2 && wireType == 2 -> namespaceUri = reader.readString()
                fieldNum == 3 && wireType == 2 -> name = reader.readString()
                fieldNum == 4 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: break
                    parseXmlAttribute(bytes, s.first, s.last + 1)?.let { attributes.add(it) }
                }
                fieldNum == 5 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: break
                    parseXmlNode(bytes, s.first, s.last + 1, depth + 1)?.let { children.add(it) }
                }
                else -> if (!reader.skipField(wireType)) break
            }
        }
        if (name.isBlank()) return null
        return PbXmlElement(namespaces, namespaceUri, name, attributes, children)
    }

    private fun parseXmlNamespace(bytes: ByteArray, start: Int, end: Int): PbXmlNamespace? {
        val reader = ProtoReader(bytes, start, end)
        var prefix = ""
        var uri = ""
        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 1 && wireType == 2 -> prefix = reader.readString()
                fieldNum == 2 && wireType == 2 -> uri = reader.readString()
                else -> if (!reader.skipField(wireType)) break
            }
        }
        return if (uri.isNotBlank()) PbXmlNamespace(prefix, uri) else null
    }

    private fun parseXmlAttribute(bytes: ByteArray, start: Int, end: Int): PbXmlAttribute? {
        val reader = ProtoReader(bytes, start, end)
        var nsUri = ""
        var name = ""
        var strValue = ""
        var compiledValue: String? = null

        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 1 && wireType == 2 -> nsUri = reader.readString()
                fieldNum == 2 && wireType == 2 -> name = reader.readString()
                fieldNum == 3 && wireType == 2 -> strValue = reader.readString()
                fieldNum == 6 && wireType == 2 -> {
                    val s = reader.readLengthSlice() ?: break
                    compiledValue = parseCompiledItem(bytes, s.first, s.last + 1)
                }
                else -> if (!reader.skipField(wireType)) break
            }
        }
        if (name.isBlank()) return null
        val finalVal = strValue.ifEmpty { compiledValue ?: "" }
        return PbXmlAttribute(nsUri, name, finalVal)
    }

    private fun parseCompiledItem(bytes: ByteArray, start: Int, end: Int): String? {
        val reader = ProtoReader(bytes, start, end)
        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            if (wireType == 2) {
                val s = reader.readLengthSlice() ?: break
                return when (fieldNum) {
                    1 -> parseReference(bytes, s.first, s.last + 1)
                    2, 3, 4, 5 -> readNestedStringField(bytes, s.first, s.last + 1, targetField = 1)
                    7 -> parsePrimitive(bytes, s.first, s.last + 1)
                    else -> null
                }
            } else {
                if (!reader.skipField(wireType)) break
            }
        }
        return null
    }

    private fun parseReference(bytes: ByteArray, start: Int, end: Int): String {
        val reader = ProtoReader(bytes, start, end)
        var id = 0
        var name = ""
        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 1 && wireType == 0 -> id = reader.readVarint().toInt()
                fieldNum == 2 && wireType == 2 -> name = reader.readString()
                else -> if (!reader.skipField(wireType)) break
            }
        }
        return when {
            name.isNotBlank() -> "@$name"
            id != 0 -> String.format(Locale.US, "@0x%08x", id)
            else -> "@null"
        }
    }

    private fun parsePrimitive(bytes: ByteArray, start: Int, end: Int): String {
        val reader = ProtoReader(bytes, start, end)
        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            when {
                fieldNum == 1 -> return "@null"
                fieldNum == 2 -> return "@empty"
                fieldNum == 3 && wireType == 5 -> return Float.fromBits(reader.readFixed32()).toString()
                fieldNum == 4 && wireType == 0 -> return "dim(0x${reader.readVarint().toString(16)})"
                fieldNum == 5 && wireType == 0 -> return "frac(0x${reader.readVarint().toString(16)})"
                fieldNum == 6 && wireType == 0 -> return reader.readVarint().toInt().toString()
                fieldNum == 7 && wireType == 0 -> return "0x${reader.readVarint().toString(16)}"
                fieldNum == 8 && wireType == 0 -> return if (reader.readVarint() != 0L) "true" else "false"
                fieldNum in 9..12 && wireType == 0 -> return String.format(Locale.US, "#%08x", reader.readVarint().toInt())
                else -> if (!reader.skipField(wireType)) break
            }
        }
        return ""
    }

    private fun renderElement(
        el: PbXmlElement,
        indentLevel: Int,
        parentNamespaces: Map<String, String>,
        sb: StringBuilder
    ) {
        val nsMap = HashMap(parentNamespaces)
        el.namespaces.forEach { ns ->
            if (ns.uri.isNotBlank() && ns.prefix.isNotBlank()) {
                nsMap[ns.uri] = ns.prefix
            }
        }
        if ("http://schemas.android.com/apk/res/android" !in nsMap) {
            nsMap["http://schemas.android.com/apk/res/android"] = "android"
        }

        val indent = "    ".repeat(indentLevel)
        sb.append("$indent<${el.name}")

        el.namespaces.forEach { ns ->
            val pfx = if (ns.prefix.isNotBlank()) ":${ns.prefix}" else ""
            sb.append("\n$indent    xmlns$pfx=\"${escapeXml(ns.uri)}\"")
        }

        el.attributes.forEach { attr ->
            val prefix = if (attr.namespaceUri.isNotBlank()) {
                nsMap[attr.namespaceUri]?.let { "$it:" } ?: ""
            } else {
                ""
            }
            if (el.attributes.size > 1 || el.namespaces.isNotEmpty()) {
                sb.append("\n$indent    $prefix${attr.name}=\"${escapeXml(attr.value)}\"")
            } else {
                sb.append(" $prefix${attr.name}=\"${escapeXml(attr.value)}\"")
            }
        }

        val elementChildren = el.children.filter { it.element != null || !it.text.isNullOrBlank() }
        if (elementChildren.isEmpty()) {
            sb.appendLine(" />")
        } else {
            sb.appendLine(">")
            elementChildren.forEach { child ->
                if (child.element != null) {
                    renderElement(child.element, indentLevel + 1, nsMap, sb)
                } else if (!child.text.isNullOrBlank()) {
                    sb.appendLine("$indent    ${escapeXml(child.text.trim())}")
                }
            }
            sb.appendLine("$indent</${el.name}>")
        }
    }

    private fun readNestedUint32Field1(bytes: ByteArray, start: Int, end: Int): Int {
        val reader = ProtoReader(bytes, start, end)
        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            if (fieldNum == 1 && wireType == 0) return reader.readVarint().toInt()
            if (!reader.skipField(wireType)) break
        }
        return 0
    }

    private fun readNestedStringField(bytes: ByteArray, start: Int, end: Int, targetField: Int): String {
        val reader = ProtoReader(bytes, start, end)
        while (reader.hasRemaining()) {
            val tag = reader.readVarint().toInt()
            if (tag <= 0) break
            val fieldNum = tag ushr 3
            val wireType = tag and 0x7
            if (fieldNum == targetField && wireType == 2) return reader.readString()
            if (!reader.skipField(wireType)) break
        }
        return ""
    }

    private fun looksPrintableUtf8(bytes: ByteArray, offset: Int, len: Int): Boolean {
        val checkLen = minOf(len, 128)
        var printable = 0
        for (i in 0 until checkLen) {
            val c = bytes[offset + i].toInt() and 0xFF
            if (c == 0) return false
            if (c in 32..126 || c == 9 || c == 10 || c == 13 || c >= 0xC2) printable++
        }
        return printable * 100 / checkLen >= 92
    }

    private fun looksLikeProtoMessage(bytes: ByteArray, start: Int, end: Int): Boolean {
        if (end - start < 2) return false
        val reader = ProtoReader(bytes, start, end)
        var fields = 0
        while (reader.hasRemaining() && fields < 12) {
            val tag = reader.readVarint()
            if (tag <= 0L) return false
            val fieldNum = (tag ushr 3).toInt()
            val wireType = (tag and 0x7L).toInt()
            if (fieldNum !in 1..5000) return false
            if (wireType !in listOf(0, 1, 2, 5)) return false
            if (!reader.skipField(wireType)) return false
            fields++
        }
        return fields > 0
    }

    private fun escapeXml(raw: String): String = raw
        .replace("&", "&amp;")
        .replace("\"", "&quot;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
}
