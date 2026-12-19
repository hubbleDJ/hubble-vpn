package dev.hvpn

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.SecureFlagPolicy

@Composable fun SourceDialog(dismiss:()->Unit) {
    val vm=Model.current
    var custom by remember { mutableStateOf(false) }
    if(custom){CustomDialog(vm,dismiss);return}
    var library by remember { mutableStateOf(false) }
    if(library){SourceLibraryDialog(vm.profile,dismiss);return}
    var content by remember { mutableStateOf("") }
    var title by remember { mutableStateOf("") }
    var skipInvalid by remember { mutableStateOf(false) }
    val kind=remember(content){pastedKeyKind(content)}
    val group=kind.isNotEmpty() && content.lineSequence().filter { it.isNotBlank() }.take(2).count()>1
    val picker=rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { files ->
        if(files.size==1) vm.importSource("",files.first(),dismiss)
        else if(files.size>1) vm.importSource("",null,dismiss,files)
    }
    HubbleDialog(onDismissRequest=dismiss,securePolicy=SecureFlagPolicy.SecureOn,
        title={T("Добавить конфигурацию",19)},text={
            Column(Modifier.verticalScroll(rememberScrollState())) {
                if(vm.data.library.isNotEmpty()){
                    Btn("Из библиотеки",R.drawable.i_layers,Modifier.fillMaxWidth()){library=true}
                    V(10)
                }
                T("Подписка HTTPS, VLESS, Hysteria2, VMess, Trojan или Shadowsocks",14,Secondary);V(8)
                HubbleField(value=content,onValueChange={content=it;skipInvalid=false},
                    maxLines=5,modifier=Modifier.fillMaxWidth().semantics { password() },
                    keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password),
                    visualTransformation=MaskedLinks,placeholder={T("По одной ссылке на строку",14,Muted)})
                if(group) {
                    V(10)
                    HubbleField(title,{title=it.take(80)},singleLine=true,modifier=Modifier.fillMaxWidth(),
                        label={T("Название источника",13,Secondary)})
                    V(8)
                    ServerKeySummary(content,skipInvalid){skipInvalid=it}
                }
                V(12);Line();V(12)
                Btn("Выбрать файл",R.drawable.i_plus,Modifier.fillMaxWidth()){
                    picker.launch(arrayOf("*/*"))
                }
                V(10);T("OpenVPN (.ovpn вместе с сертификатами или ZIP), WireGuard (.conf), JSON Xray или список ключей. До 2 МБ.",13,Muted)
                if(vm.profile.sources.isEmpty()) {V(12);Btn("Свой сервер",R.drawable.i_server,Modifier.fillMaxWidth()){custom=true}}
                V(12);T("Ключи и адрес подписки хранятся на этом устройстве в зашифрованном виде.",13,Muted)
            }
        },confirmButton={Btn("Добавить",primary=true,enabled=content.isNotBlank() && (!group || title.isNotBlank())) {
            vm.importSource(content,null,dismiss,name=if(group)title else "",kind=kind,skipInvalid=skipInvalid)
        }},dismissButton={Btn("Отмена",click=dismiss)})
}
