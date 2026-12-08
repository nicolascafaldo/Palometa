package com.example.parser

import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import com.example.model.DalvikInstruction
import com.example.model.DexClassInfo
import com.example.model.DexMethodInfo
import com.example.ui.theme.DexScopeSyntaxColors

/**
 * Lifts Dalvik bytecode into structured Java-style decompiled source code on-device.
 */
object DalvikDecompiler {

    fun decompileClass(
        cls: DexClassInfo,
        dexHandle: ParsedDexHandle?,
        maxChars: Int = 140_000
    ): String {
        val sb = StringBuilder(4096)
        val pkg = cls.packageName.takeIf { it != "<default>" && it.isNotBlank() }
        val simpleName = cls.displayName.substringAfterLast('.')

        if (pkg != null) {
            sb.appendLine("package $pkg;")
            sb.appendLine()
        }
        cls.sourceFile?.takeIf { it.isNotBlank() }?.let {
            sb.appendLine("// Source file: $it")
        }
        sb.appendLine("// Descriptor: ${cls.descriptor}")

        val isInterface = cls.accessFlags.contains("interface")
        val cleanedClassFlags = cls.accessFlags
            .split(' ')
            .filter { it.isNotBlank() && it != "interface" && it != "synthetic" }
            .joinToString(" ")
        val prefix = if (cleanedClassFlags.isNotBlank()) "$cleanedClassFlags " else ""
        val kind = if (isInterface) "interface" else "class"
        val extendsClause = if (!isInterface && cls.superClass != "java.lang.Object" && cls.superClass != "None") {
            " extends ${shortType(cls.superDescriptor)}"
        } else {
            ""
        }
        sb.appendLine("${prefix}$kind $simpleName$extendsClause {")

        if (cls.fields.isNotEmpty()) {
            sb.appendLine()
            for (f in cls.fields) {
                val fFlags = f.accessFlags
                    .split(' ')
                    .filter { it.isNotBlank() && it != "synthetic" }
                    .joinToString(" ")
                val fPrefix = if (fFlags.isNotBlank()) "$fFlags " else ""
                sb.appendLine("    $fPrefix${shortType(f.typeDescriptor)} ${f.name};")
            }
        }

        val allMethods = cls.directMethods + cls.virtualMethods
        var truncated = false
        for (method in allMethods) {
            if (sb.length >= maxChars) {
                truncated = true
                break
            }
            sb.appendLine()
            appendDecompiledMethod(sb, simpleName, method, dexHandle)
        }

        if (truncated) {
            sb.appendLine()
            sb.appendLine("    // ... remaining methods truncated for display; open individual methods in the Methods tab.")
        }

        sb.appendLine("}")
        return sb.toString()
    }

    private fun appendDecompiledMethod(
        sb: StringBuilder,
        classSimpleName: String,
        method: DexMethodInfo,
        dexHandle: ParsedDexHandle?
    ) {
        val isStatic = method.accessFlags.contains("static")
        val isConstructor = method.name == "<init>"
        val isStaticInit = method.name == "<clinit>"
        val isAbstractOrNative = method.codeOffset <= 0 || method.insnsSizeWords <= 0

        val parsedSig = parseRawPrototype(method.rawPrototype)
        val modifiers = method.accessFlags
            .split(' ')
            .filter { it.isNotBlank() && it != "constructor" && it != "synthetic" }
            .joinToString(" ")
        val modPrefix = if (modifiers.isNotBlank()) "$modifiers " else ""

        if (isStaticInit) {
            sb.appendLine("    static {")
        } else {
            val paramList = parsedSig.paramTypes.mapIndexed { idx, t -> "$t p$idx" }.joinToString(", ")
            val header = if (isConstructor) {
                "    $modPrefix$classSimpleName($paramList)"
            } else {
                "    $modPrefix${parsedSig.returnType} ${method.name}($paramList)"
            }
            if (isAbstractOrNative) {
                sb.appendLine("$header;")
                return
            }
            sb.appendLine("$header {")
        }

        if (dexHandle == null) {
            sb.appendLine("        // Bytecode unavailable for decompilation")
            sb.appendLine("    }")
            return
        }

        val insns = dexHandle.disassemble(method, maxInstructions = 400)
        if (insns.isEmpty()) {
            sb.appendLine("    }")
            return
        }

        // Map parameter registers: last `insSize` registers hold `this` (if non-static) and arguments
        val regNames = HashMap<String, String>()
        val firstParamReg = (method.registersSize - method.insSize).coerceAtLeast(0)
        var regCursor = firstParamReg
        if (!isStatic && !isStaticInit) {
            regNames["v$regCursor"] = "this"
            regCursor++
        }
        parsedSig.paramTypes.forEachIndexed { idx, typeName ->
            regNames["v$regCursor"] = "p$idx"
            regCursor += if (typeName == "long" || typeName == "double") 2 else 1
        }

        fun reg(r: String): String = regNames[r.trim()] ?: r.trim()

        // Collect jump targets so we only emit labels where branches actually land
        val branchTargets = HashSet<Int>()
        for (insn in insns) {
            extractTargetByteOffset(insn)?.let { branchTargets.add(it) }
        }

        var lastCallExpr: String? = null
        val pendingNewInstance = HashMap<String, String>()

        for (i in insns.indices) {
            val insn = insns[i]
            if (insn.offsetBytes in branchTargets) {
                sb.appendLine("    L_${insn.offsetHex}:")
            }

            val op = insn.opcode
            val ops = insn.operands
            val cmt = insn.comment

            when {
                op == "nop" -> Unit

                op == "return-void" -> {
                    if (i < insns.lastIndex) sb.appendLine("        return;")
                }

                op.startsWith("return") -> {
                    sb.appendLine("        return ${reg(ops)};")
                }

                op == "throw" -> {
                    sb.appendLine("        throw ${reg(ops)};")
                }

                op == "monitor-enter" -> {
                    sb.appendLine("        synchronized (${reg(ops)}) { // monitor-enter")
                }

                op == "monitor-exit" -> {
                    sb.appendLine("        } // monitor-exit ${reg(ops)}")
                }

                op == "const-string" || op == "const-string/jumbo" -> {
                    val dst = ops.substringBefore(',').trim()
                    val literal = cmt.ifBlank { "\"\"" }
                    sb.appendLine("        String ${reg(dst)} = $literal;")
                }

                op == "const-class" -> {
                    val dst = ops.substringBefore(',').trim()
                    val clsRef = cmt.ifBlank { "Object" }
                    sb.appendLine("        Class<?> ${reg(dst)} = $clsRef.class;")
                }

                op.startsWith("const-wide") -> {
                    val dst = ops.substringBefore(',').trim()
                    val lit = ops.substringAfter('#', "0").trim()
                    sb.appendLine("        long ${reg(dst)} = ${lit}L;")
                }

                op.startsWith("const") -> {
                    val dst = ops.substringBefore(',').trim()
                    val lit = ops.substringAfter('#', "0").trim()
                    sb.appendLine("        int ${reg(dst)} = $lit;")
                }

                op.startsWith("move-result") -> {
                    val dst = ops.trim()
                    val expr = lastCallExpr ?: "result"
                    lastCallExpr = null
                    sb.appendLine("        var ${reg(dst)} = $expr;")
                }

                op == "move-exception" -> {
                    sb.appendLine("        Throwable ${reg(ops)} = /* caught exception */;")
                }

                op.startsWith("move") -> {
                    val parts = ops.split(',')
                    if (parts.size == 2) {
                        sb.appendLine("        ${reg(parts[0])} = ${reg(parts[1])};")
                    }
                }

                op == "new-instance" -> {
                    val dst = ops.substringBefore(',').trim()
                    val typeName = cmt.ifBlank { "Object" }
                    pendingNewInstance[dst] = typeName
                    sb.appendLine("        $typeName ${reg(dst)} = new $typeName(/* uninit */);")
                }

                op == "new-array" -> {
                    val parts = ops.split(',')
                    if (parts.size >= 2) {
                        val typeName = cmt.removeSuffix("[]").ifBlank { "Object" }
                        sb.appendLine("        ${reg(parts[0])} = new $typeName[${reg(parts[1])}];")
                    }
                }

                op == "array-length" -> {
                    val parts = ops.split(',')
                    if (parts.size == 2) {
                        sb.appendLine("        int ${reg(parts[0])} = ${reg(parts[1])}.length;")
                    }
                }

                op == "check-cast" -> {
                    val dst = ops.substringBefore(',').trim()
                    val typeName = cmt.ifBlank { "Object" }
                    sb.appendLine("        ${reg(dst)} = ($typeName) ${reg(dst)};")
                }

                op == "instance-of" -> {
                    val parts = ops.split(',')
                    if (parts.size >= 2) {
                        val typeName = cmt.ifBlank { "Object" }
                        sb.appendLine("        boolean ${reg(parts[0])} = ${reg(parts[1])} instanceof $typeName;")
                    }
                }

                op.startsWith("iget") -> {
                    val parts = ops.split(',')
                    if (parts.size >= 2) {
                        val fieldName = extractFieldName(cmt)
                        sb.appendLine("        var ${reg(parts[0])} = ${reg(parts[1])}.$fieldName;")
                    }
                }

                op.startsWith("iput") -> {
                    val parts = ops.split(',')
                    if (parts.size >= 2) {
                        val fieldName = extractFieldName(cmt)
                        sb.appendLine("        ${reg(parts[1])}.$fieldName = ${reg(parts[0])};")
                    }
                }

                op.startsWith("sget") -> {
                    val dst = ops.substringBefore(',').trim()
                    val fieldRef = extractStaticFieldRef(cmt)
                    sb.appendLine("        var ${reg(dst)} = $fieldRef;")
                }

                op.startsWith("sput") -> {
                    val src = ops.substringBefore(',').trim()
                    val fieldRef = extractStaticFieldRef(cmt)
                    sb.appendLine("        $fieldRef = ${reg(src)};")
                }

                op.startsWith("aget") -> {
                    val parts = ops.split(',')
                    if (parts.size == 3) {
                        sb.appendLine("        var ${reg(parts[0])} = ${reg(parts[1])}[${reg(parts[2])}];")
                    }
                }

                op.startsWith("aput") -> {
                    val parts = ops.split(',')
                    if (parts.size == 3) {
                        sb.appendLine("        ${reg(parts[1])}[${reg(parts[2])}] = ${reg(parts[0])};")
                    }
                }

                op.startsWith("invoke-") -> {
                    val argRegs = extractInvokeRegisters(ops).map { reg(it) }
                    val callExpr = formatInvokeCall(op, argRegs, cmt, pendingNewInstance)
                    val nextOp = insns.getOrNull(i + 1)?.opcode ?: ""
                    if (nextOp.startsWith("move-result")) {
                        lastCallExpr = callExpr
                    } else {
                        sb.appendLine("        $callExpr;")
                    }
                }

                op.startsWith("goto") -> {
                    val target = ops.trim().removePrefix("0x").uppercase()
                    sb.appendLine("        goto L_$target;")
                }

                op.startsWith("if-") -> {
                    val condLine = formatConditionalBranch(op, ops, ::reg)
                    sb.appendLine("        $condLine")
                }

                op == "packed-switch" || op == "sparse-switch" -> {
                    val v = ops.substringBefore(',').trim()
                    sb.appendLine("        switch (${reg(v)}) { /* $op table @ ${ops.substringAfter(',').trim()} */ }")
                }

                else -> {
                    val lifted = liftArithmeticOrConversion(op, ops, ::reg)
                    if (lifted != null) {
                        sb.appendLine("        $lifted")
                    } else {
                        val cmtPart = if (cmt.isNotBlank()) " // $cmt" else ""
                        sb.appendLine("        /* $op $ops */$cmtPart")
                    }
                }
            }
        }

        sb.appendLine("    }")
    }

    private data class ParsedProto(val paramTypes: List<String>, val returnType: String)

    private fun parseRawPrototype(raw: String): ParsedProto {
        if (!raw.startsWith("(") || !raw.contains(")")) {
            return ParsedProto(emptyList(), "void")
        }
        val paramsPart = raw.substring(1, raw.indexOf(')'))
        val retPart = raw.substring(raw.indexOf(')') + 1)
        val params = mutableListOf<String>()
        var idx = 0
        while (idx < paramsPart.length) {
            val start = idx
            while (idx < paramsPart.length && paramsPart[idx] == '[') idx++
            if (idx >= paramsPart.length) break
            if (paramsPart[idx] == 'L') {
                val semi = paramsPart.indexOf(';', idx)
                idx = if (semi >= 0) semi + 1 else paramsPart.length
            } else {
                idx++
            }
            params.add(shortType(paramsPart.substring(start, idx)))
        }
        return ParsedProto(params, shortType(retPart.ifBlank { "V" }))
    }

    private fun shortType(desc: String): String = when (desc) {
        "V" -> "void"
        "Z" -> "boolean"
        "B" -> "byte"
        "S" -> "short"
        "C" -> "char"
        "I" -> "int"
        "J" -> "long"
        "F" -> "float"
        "D" -> "double"
        else -> when {
            desc.startsWith("[") -> "${shortType(desc.substring(1))}[]"
            desc.startsWith("L") && desc.endsWith(";") ->
                desc.substring(1, desc.length - 1).substringAfterLast('/').replace('$', '.')
            else -> desc
        }
    }

    private fun extractTargetByteOffset(insn: DalvikInstruction): Int? {
        if (!insn.opcode.startsWith("if-") && !insn.opcode.startsWith("goto")) return null
        val hexPart = insn.operands.substringAfterLast("0x", "").trim()
        return hexPart.toIntOrNull(16)
    }

    private fun extractFieldName(comment: String): String {
        val beforeColon = comment.substringBefore(':').trim()
        return beforeColon.substringAfterLast('.').ifBlank { "field" }
    }

    private fun extractStaticFieldRef(comment: String): String {
        val beforeColon = comment.substringBefore(':').trim()
        return beforeColon.ifBlank { "StaticField" }
    }

    private fun extractInvokeRegisters(operands: String): List<String> {
        val inside = operands.substringAfter('{', "").substringBefore('}', "").trim()
        if (inside.isEmpty()) return emptyList()
        if (inside.contains("..")) {
            val start = inside.substringBefore("..").trim().removePrefix("v").toIntOrNull() ?: return emptyList()
            val end = inside.substringAfter("..").trim().removePrefix("v").toIntOrNull() ?: return emptyList()
            return (start..minOf(end, start + 15)).map { "v$it" }
        }
        return inside.split(',').map { it.trim() }.filter { it.isNotEmpty() }
    }

    private fun formatInvokeCall(
        op: String,
        regs: List<String>,
        comment: String,
        pendingNew: MutableMap<String, String>
    ): String {
        val methodHeader = comment.substringBefore('(').trim()
        val owner = methodHeader.substringBeforeLast('.', "Target")
        val methodName = methodHeader.substringAfterLast('.', "call")
        val isStatic = op.startsWith("invoke-static")

        if (methodName == "<init>" && regs.isNotEmpty()) {
            val recv = regs.first()
            val args = regs.drop(1).joinToString(", ")
            if (recv == "this") {
                return "super($args)"
            }
            val newType = pendingNew.remove(recv) ?: owner
            return "$recv = new $newType($args)"
        }

        return if (isStatic) {
            "$owner.$methodName(${regs.joinToString(", ")})"
        } else {
            val receiver = regs.firstOrNull() ?: "this"
            val args = regs.drop(1).joinToString(", ")
            val callReceiver = if (op.startsWith("invoke-super")) "super" else receiver
            "$callReceiver.$methodName($args)"
        }
    }

    private fun formatConditionalBranch(op: String, ops: String, reg: (String) -> String): String {
        val parts = ops.split(',').map { it.trim() }
        val target = parts.lastOrNull()?.removePrefix("0x")?.uppercase() ?: "0000"
        val cmp = when (op) {
            "if-eq", "if-eqz" -> "=="
            "if-ne", "if-nez" -> "!="
            "if-lt", "if-ltz" -> "<"
            "if-ge", "if-gez" -> ">="
            "if-gt", "if-gtz" -> ">"
            "if-le", "if-lez" -> "<="
            else -> "=="
        }
        return if (op.endsWith("z") && parts.size >= 2) {
            "if (${reg(parts[0])} $cmp 0) goto L_$target;"
        } else if (parts.size >= 3) {
            "if (${reg(parts[0])} $cmp ${reg(parts[1])}) goto L_$target;"
        } else {
            "if (/* $op $ops */) goto L_$target;"
        }
    }

    private fun liftArithmeticOrConversion(op: String, ops: String, reg: (String) -> String): String? {
        val parts = ops.split(',').map { it.trim() }
        val binSymbol = when {
            op.startsWith("add-") -> "+"
            op.startsWith("sub-") -> "-"
            op.startsWith("mul-") -> "*"
            op.startsWith("div-") -> "/"
            op.startsWith("rem-") -> "%"
            op.startsWith("and-") -> "&"
            op.startsWith("or-") -> "|"
            op.startsWith("xor-") -> "^"
            op.startsWith("shl-") -> "<<"
            op.startsWith("shr-") -> ">>"
            op.startsWith("ushr-") -> ">>>"
            else -> null
        }
        if (binSymbol != null) {
            return when {
                op.contains("/2addr") && parts.size == 2 ->
                    "${reg(parts[0])} $binSymbol= ${reg(parts[1])};"
                op.contains("/lit") && parts.size == 3 ->
                    "${reg(parts[0])} = ${reg(parts[1])} $binSymbol ${parts[2].removePrefix("#")};"
                parts.size == 3 ->
                    "${reg(parts[0])} = ${reg(parts[1])} $binSymbol ${reg(parts[2])};"
                else -> null
            }
        }
        if (parts.size == 2) {
            return when {
                op.startsWith("neg-") -> "${reg(parts[0])} = -${reg(parts[1])};"
                op.startsWith("not-") -> "${reg(parts[0])} = ~${reg(parts[1])};"
                op.endsWith("-to-int") -> "int ${reg(parts[0])} = (int) ${reg(parts[1])};"
                op.endsWith("-to-long") -> "long ${reg(parts[0])} = (long) ${reg(parts[1])};"
                op.endsWith("-to-float") -> "float ${reg(parts[0])} = (float) ${reg(parts[1])};"
                op.endsWith("-to-double") -> "double ${reg(parts[0])} = (double) ${reg(parts[1])};"
                op.endsWith("-to-byte") -> "byte ${reg(parts[0])} = (byte) ${reg(parts[1])};"
                op.endsWith("-to-char") -> "char ${reg(parts[0])} = (char) ${reg(parts[1])};"
                op.endsWith("-to-short") -> "short ${reg(parts[0])} = (short) ${reg(parts[1])};"
                else -> null
            }
        }
        if (parts.size == 3 && (op.startsWith("cmp"))) {
            return "int ${reg(parts[0])} = compare(${reg(parts[1])}, ${reg(parts[2])});"
        }
        return null
    }
}

object JavaSyntaxHighlighter {
    private val keywordRegex = Regex(
        """\b(package|import|public|private|protected|static|final|abstract|synchronized|native|class|interface|extends|implements|new|return|throw|if|else|goto|switch|var|void|boolean|byte|short|char|int|long|float|double|this|super|instanceof|null|true|false)\b"""
    )
    private val stringRegex = Regex(""""(?:\\.|[^"\\])*"""")
    private val numberRegex = Regex("""\b(0x[0-9A-Fa-f]+|\d+L?)\b""")

    fun highlight(source: String, syntax: DexScopeSyntaxColors): AnnotatedString {
        return buildAnnotatedString {
            val lines = source.split('\n')
            lines.forEachIndexed { idx, line ->
                val commentPos = findLineComment(line)
                val codePart = if (commentPos >= 0) line.substring(0, commentPos) else line
                val commentPart = if (commentPos >= 0) line.substring(commentPos) else ""

                if (codePart.isNotEmpty()) {
                    val spans = Array<SpanStyle?>(codePart.length) { null }
                    keywordRegex.findAll(codePart).forEach { m ->
                        val style = SpanStyle(color = syntax.opcode, fontWeight = FontWeight.SemiBold)
                        for (i in m.range) spans[i] = style
                    }
                    numberRegex.findAll(codePart).forEach { m ->
                        val style = SpanStyle(color = syntax.register)
                        for (i in m.range) spans[i] = style
                    }
                    stringRegex.findAll(codePart).forEach { m ->
                        val style = SpanStyle(color = syntax.stringLiteral)
                        for (i in m.range) spans[i] = style
                    }

                    var i = 0
                    while (i < codePart.length) {
                        val st = spans[i]
                        var j = i + 1
                        while (j < codePart.length && spans[j] == st) j++
                        val chunk = codePart.substring(i, j)
                        if (st != null) withStyle(st) { append(chunk) } else append(chunk)
                        i = j
                    }
                }

                if (commentPart.isNotEmpty()) {
                    withStyle(SpanStyle(color = syntax.addressOffset)) {
                        append(commentPart)
                    }
                }
                if (idx < lines.lastIndex) append('\n')
            }
        }
    }

    private fun findLineComment(line: String): Int {
        var inQuote = false
        var escaped = false
        for (i in 0 until line.length - 1) {
            val ch = line[i]
            if (escaped) {
                escaped = false
                continue
            }
            if (ch == '\\') {
                escaped = true
            } else if (ch == '"') {
                inQuote = !inQuote
            } else if (!inQuote && ch == '/' && line[i + 1] == '/') {
                return i
            }
        }
        return -1
    }
}
