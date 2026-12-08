package com.example.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Clear
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.example.model.ApkAnalysis
import com.example.model.ElfAnalysis
import com.example.model.ElfSymbolInfo
import com.example.model.NativeFunctionDecompilation
import com.example.parser.BinaryFormatters
import com.example.parser.JavaSyntaxHighlighter
import com.example.ui.components.SectionLabel
import com.example.ui.components.StatusPill
import com.example.ui.components.TerminalCard
import com.example.ui.theme.LocalDexScopeSyntax
import com.example.ui.theme.MonoCodeStyle
import com.example.ui.theme.MonoLabelStyle

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun ElfInspectorScreen(
    analysis: ApkAnalysis,
    selectedElf: ElfAnalysis?,
    symbolQuery: String,
    selectedNativeSymbol: ElfSymbolInfo?,
    nativeDecompilation: NativeFunctionDecompilation?,
    isDecompilingNative: Boolean,
    onSelectElf: (ElfAnalysis?) -> Unit,
    onSymbolQueryChange: (String) -> Unit,
    onSelectSymbol: (ElfAnalysis, ElfSymbolInfo) -> Unit,
    onCloseSymbol: () -> Unit,
    onCopiedNotice: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    if (selectedElf != null && selectedNativeSymbol != null) {
        BackHandler { onCloseSymbol() }
        NativeFunctionDecompileView(
            elf = selectedElf,
            symbol = selectedNativeSymbol,
            decompilation = nativeDecompilation,
            isLoading = isDecompilingNative,
            onBack = onCloseSymbol,
            onCopiedNotice = onCopiedNotice,
            modifier = modifier
        )
        return
    }

    if (selectedElf != null) {
        BackHandler { onSelectElf(null) }
        ElfDetailView(
            elf = selectedElf,
            symbolQuery = symbolQuery,
            onSymbolQueryChange = onSymbolQueryChange,
            onSelectSymbol = { sym -> onSelectSymbol(selectedElf, sym) },
            onBack = { onSelectElf(null) },
            modifier = modifier
        )
        return
    }

    if (analysis.elfFiles.isEmpty()) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .padding(24.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Icon(
                imageVector = Icons.Filled.Memory,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.size(40.dp)
            )
            Spacer(modifier = Modifier.height(12.dp))
            Text(
                text = "No Native ELF (.so) Libraries",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onBackground
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "This package contains pure Dalvik/ART bytecode without lib/<abi>/*.so shared objects.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
        return
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        item {
            SectionLabel(
                title = "Native Shared Libraries (${analysis.elfFiles.size})",
                subtitle = "ABIs: ${analysis.availableAbis.joinToString(", ")} · Tap any .so to disassemble & decompile symbols",
                modifier = Modifier.widthIn(max = 760.dp)
            )
        }

        items(analysis.elfFiles, key = { it.uniqueKey }) { elf ->
            TerminalCard(
                modifier = Modifier
                    .widthIn(max = 760.dp)
                    .testTag("elf_card_${elf.abi}_${elf.fileName}"),
                onClick = { onSelectElf(elf) }
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = elf.fileName,
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                            Text(
                                text = "${elf.abi} · ${BinaryFormatters.formatBytes(elf.fileSize)} · ${elf.machineName}",
                                style = MonoLabelStyle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        StatusPill(
                            text = elf.elfClass,
                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        StatusPill(
                            text = elf.sourceSplitName,
                            containerColor = MaterialTheme.colorScheme.surfaceVariant,
                            contentColor = MaterialTheme.colorScheme.onSurface
                        )
                        StatusPill(
                            text = elf.ghidraLanguageId,
                            containerColor = MaterialTheme.colorScheme.secondaryContainer,
                            contentColor = MaterialTheme.colorScheme.onSecondaryContainer
                        )
                        StatusPill(
                            text = "${elf.dynamicSymbols.size} syms",
                            containerColor = MaterialTheme.colorScheme.surfaceVariant,
                            contentColor = MaterialTheme.colorScheme.onSurface
                        )
                        if (elf.hasJniOnLoad || elf.jniExports.isNotEmpty()) {
                            StatusPill(
                                text = "JNI (${elf.jniExports.size} exports)",
                                containerColor = MaterialTheme.colorScheme.tertiaryContainer,
                                contentColor = MaterialTheme.colorScheme.onTertiaryContainer
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ElfDetailView(
    elf: ElfAnalysis,
    symbolQuery: String,
    onSymbolQueryChange: (String) -> Unit,
    onSelectSymbol: (ElfSymbolInfo) -> Unit,
    onBack: () -> Unit,
    modifier: Modifier = Modifier
) {
    val syntax = LocalDexScopeSyntax.current
    var activeTab by rememberSaveable { mutableIntStateOf(1) }

    val filteredSymbols = remember(elf.dynamicSymbols, symbolQuery) {
        if (symbolQuery.isBlank()) elf.dynamicSymbols
        else elf.dynamicSymbols.filter {
            it.name.contains(symbolQuery, ignoreCase = true) ||
                it.sectionName.contains(symbolQuery, ignoreCase = true)
        }
    }

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = onBack,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("elf_detail_back")
            ) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to ELF list")
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = elf.fileName,
                    style = MaterialTheme.typography.titleLarge,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${elf.sourceSplitName} · ${elf.entryPath} · ${elf.ghidraLanguageId}",
                    style = MonoLabelStyle,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }

        TerminalCard(
            modifier = Modifier
                .padding(horizontal = 16.dp, vertical = 6.dp)
                .widthIn(max = 760.dp)
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = "${elf.elfClass} · ${elf.endianness} · ${elf.elfType}",
                    style = MonoLabelStyle,
                    color = MaterialTheme.colorScheme.onSurface
                )
                Text(
                    text = "Machine: ${elf.machineName} · Entry: ${elf.entryPointHex} · PHDRs: ${elf.programHeadersCount}",
                    style = MonoLabelStyle,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Text(
                    text = "Ghidra Spec: ${elf.ghidraLanguageId} / ${elf.ghidraCompilerSpec}",
                    style = MonoLabelStyle,
                    color = syntax.stringLiteral
                )
            }
        }

        PrimaryTabRow(selectedTabIndex = activeTab) {
            Tab(
                selected = activeTab == 0,
                onClick = { activeTab = 0 },
                text = { Text("Sections (${elf.sections.size})") }
            )
            Tab(
                selected = activeTab == 1,
                onClick = { activeTab = 1 },
                text = { Text("Symbols (${elf.dynamicSymbols.size})") }
            )
        }

        if (activeTab == 0) {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                items(elf.sections, key = { it.index }) { sec ->
                    TerminalCard(modifier = Modifier.widthIn(max = 760.dp)) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = sec.name,
                                    style = MonoCodeStyle,
                                    fontWeight = FontWeight.Bold,
                                    color = syntax.opcode
                                )
                                Text(
                                    text = "${sec.typeName} · vaddr ${sec.addrHex} · off ${sec.offsetHex}",
                                    style = MonoLabelStyle,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                StatusPill(
                                    text = sec.flags,
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant,
                                    contentColor = MaterialTheme.colorScheme.onSurface
                                )
                                Spacer(modifier = Modifier.height(4.dp))
                                Text(
                                    text = BinaryFormatters.formatBytes(sec.sizeBytes),
                                    style = MonoLabelStyle,
                                    color = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }
                }
            }
        } else {
            OutlinedTextField(
                value = symbolQuery,
                onValueChange = onSymbolQueryChange,
                placeholder = { Text("Filter functions, JNI exports, or sections…") },
                leadingIcon = { Icon(Icons.Filled.Search, contentDescription = null) },
                trailingIcon = {
                    if (symbolQuery.isNotEmpty()) {
                        IconButton(
                            onClick = { onSymbolQueryChange("") },
                            modifier = Modifier.minimumInteractiveComponentSize()
                        ) {
                            Icon(Icons.Filled.Clear, contentDescription = "Clear symbol search")
                        }
                    }
                },
                singleLine = true,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 8.dp)
                    .testTag("elf_symbol_search")
            )

            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(16.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                if (filteredSymbols.isEmpty()) {
                    item {
                        Text(
                            text = "No matching ELF symbols found.",
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                items(filteredSymbols) { sym ->
                    TerminalCard(
                        modifier = Modifier
                            .widthIn(max = 760.dp)
                            .testTag("elf_sym_${sym.name.take(32)}"),
                        onClick = if (sym.canDisassemble) ({ onSelectSymbol(sym) }) else null
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Text(
                                    text = sym.name,
                                    style = MonoCodeStyle,
                                    color = if (sym.isJni) syntax.nativeTag else MaterialTheme.colorScheme.onSurface,
                                    modifier = Modifier.weight(1f),
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis
                                )
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    if (sym.isJni) {
                                        StatusPill(
                                            text = "JNI",
                                            containerColor = MaterialTheme.colorScheme.errorContainer,
                                            contentColor = MaterialTheme.colorScheme.onErrorContainer
                                        )
                                    }
                                    if (sym.canDisassemble) {
                                        StatusPill(
                                            text = "ASM / C",
                                            containerColor = MaterialTheme.colorScheme.primaryContainer,
                                            contentColor = MaterialTheme.colorScheme.onPrimaryContainer
                                        )
                                    }
                                }
                            }
                            HorizontalDivider(color = syntax.borderSubtle)
                            val secLabel = if (sym.sectionName.isNotBlank()) " · ${sym.sectionName}" else ""
                            val sizeLabel = if (sym.sizeBytes > 0L) " · ${sym.sizeBytes}B" else ""
                            Text(
                                text = "${sym.binding} · ${sym.type} · ${if (sym.isExported) "EXPORTED" else "IMPORT"} · ${sym.valueHex}$sizeLabel$secLabel",
                                style = MonoLabelStyle,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            if (sym.canDisassemble) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        imageVector = Icons.Filled.Code,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.secondary,
                                        modifier = Modifier.size(14.dp)
                                    )
                                    Spacer(modifier = Modifier.width(6.dp))
                                    Text(
                                        text = "Tap to disassemble machine code & decompile Pseudo-C",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.secondary
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun NativeFunctionDecompileView(
    elf: ElfAnalysis,
    symbol: ElfSymbolInfo,
    decompilation: NativeFunctionDecompilation?,
    isLoading: Boolean,
    onBack: () -> Unit,
    onCopiedNotice: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val syntax = LocalDexScopeSyntax.current
    val clipboard = LocalClipboardManager.current
    var activeTab by rememberSaveable { mutableIntStateOf(0) }

    Column(modifier = modifier.fillMaxSize()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 8.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = onBack,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .testTag("native_decompile_back")
            ) {
                Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back to ELF symbols")
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = symbol.name,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                Text(
                    text = "${elf.fileName} · ${symbol.valueHex} · ${elf.machineName}",
                    style = MonoLabelStyle,
                    color = MaterialTheme.colorScheme.primary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }
            if (!isLoading && decompilation != null) {
                IconButton(
                    onClick = {
                        val payload = if (activeTab == 0) {
                            decompilation.pseudoC
                        } else {
                            buildString {
                                appendLine("; ${symbol.name} @ ${symbol.valueHex} (${decompilation.architecture})")
                                decompilation.instructions.forEach { insn ->
                                    val cmt = if (insn.comment.isNotEmpty()) " ; ${insn.comment}" else ""
                                    appendLine("${insn.addressHex}:  ${insn.rawHex}   ${insn.mnemonic} ${insn.operands}$cmt")
                                }
                            }
                        }
                        clipboard.setText(AnnotatedString(payload))
                        onCopiedNotice(if (activeTab == 0) "Pseudo-C" else "Native ASM")
                    },
                    modifier = Modifier
                        .minimumInteractiveComponentSize()
                        .testTag("copy_native_decompile_button")
                ) {
                    Icon(Icons.Filled.ContentCopy, contentDescription = "Copy native code")
                }
            }
        }

        PrimaryTabRow(selectedTabIndex = activeTab) {
            Tab(
                selected = activeTab == 0,
                onClick = { activeTab = 0 },
                text = { Text("Pseudo-C Decompiled") }
            )
            Tab(
                selected = activeTab == 1,
                onClick = { activeTab = 1 },
                text = { Text("Disassembly (${decompilation?.instructions?.size ?: 0})") }
            )
        }

        if (isLoading) {
            Box(
                modifier = Modifier.fillMaxSize(),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    CircularProgressIndicator()
                    Text(
                        text = "Streaming function bytes & lifting to Pseudo-C…",
                        style = MonoLabelStyle,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            return
        }

        if (decompilation == null) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(24.dp),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = "Unable to read machine code bytes for ${symbol.name} (file offset ${symbol.fileOffset}).",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
            return
        }

        if (activeTab == 0) {
            val highlightedC = remember(decompilation.pseudoC, syntax) {
                JavaSyntaxHighlighter.highlight(decompilation.pseudoC, syntax)
            }
            SelectionContainer {
                Text(
                    text = highlightedC,
                    style = MonoCodeStyle,
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .horizontalScroll(rememberScrollState())
                        .padding(16.dp)
                        .testTag("native_pseudoc_viewer")
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .horizontalScroll(rememberScrollState())
                    .testTag("native_asm_viewer"),
                contentPadding = PaddingValues(14.dp),
                verticalArrangement = Arrangement.spacedBy(5.dp)
            ) {
                items(decompilation.instructions, key = { it.addressHex }) { insn ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = insn.addressHex,
                            style = MonoCodeStyle,
                            color = syntax.addressOffset,
                            modifier = Modifier.width(104.dp)
                        )
                        Text(
                            text = insn.rawHex,
                            style = MonoLabelStyle,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.width(108.dp)
                        )
                        Text(
                            text = insn.mnemonic,
                            style = MonoCodeStyle,
                            fontWeight = FontWeight.Bold,
                            color = syntax.opcode,
                            modifier = Modifier.width(92.dp)
                        )
                        if (insn.operands.isNotEmpty()) {
                            Text(
                                text = insn.operands,
                                style = MonoCodeStyle,
                                color = syntax.register
                            )
                            Spacer(modifier = Modifier.width(12.dp))
                        }
                        if (insn.comment.isNotEmpty()) {
                            Text(
                                text = "; ${insn.comment}",
                                style = MonoCodeStyle,
                                color = syntax.stringLiteral
                            )
                        }
                    }
                }
                item { Spacer(modifier = Modifier.height(16.dp)) }
            }
        }
    }
}
