package dev.hvpn

import androidx.compose.foundation.layout.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.OffsetMapping
import androidx.compose.ui.text.input.TransformedText
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp

internal const val MAX_KEY_LINES=100
internal const val MAX_KEY_CHARS=1_000_000

internal fun keyKind(link:String):String=when(link.substringBefore("://","").lowercase()) {
    "vless"->"vless"
    "hy2","hysteria2"->"hysteria2"
    else->""
}

// Keep the generic Xray/mixed-list importer for other kinds of input.
internal fun pastedKeyKind(text:String):String {
    val first=text.trimStart()
    if(!first.startsWith("vless://",true) && !first.startsWith("hy2://",true) &&
        !first.startsWith("hysteria2://",true))return ""
    val kind=keyKind(first)
    return if(text.lineSequence().any { "://" in it && keyKind(it.trim())!=kind }) "" else kind
}

internal val MaskedLinks=VisualTransformation { value->
    val mask=CharArray(value.length) { if(value[it]=='\n') '\n' else '•' }
    TransformedText(AnnotatedString(mask.concatToString()),OffsetMapping.Identity)
}

@Composable internal fun ServerKeySummary(text:String,skip:Boolean,onSkip:(Boolean)->Unit) {
    val count=remember(text){text.lineSequence().count { it.isNotBlank() }}
    val tooLarge=count>MAX_KEY_LINES || text.length>MAX_KEY_CHARS
    T(when {
        tooLarge->"Список слишком большой. Вставь до 100 ссылок."
        count==0->"По одной ссылке на строку, до 100. Все серверы сохранятся в одном источнике."
        else->"Один источник · строк $count из $MAX_KEY_LINES. Повторы пропустим."
    },13,if(tooLarge)Bad else Secondary)
    if(count in 2..MAX_KEY_LINES) {
        Row(Modifier.fillMaxWidth(),verticalAlignment=Alignment.CenterVertically) {
            Box(Modifier.weight(1f)){T("Пропустить строки с ошибками",14,Secondary)}
            Toggle(skip,"пропуск строк с ошибками"){onSkip(!skip)}
        }
    }
}
