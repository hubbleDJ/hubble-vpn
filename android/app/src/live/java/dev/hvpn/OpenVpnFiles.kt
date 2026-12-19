package dev.hvpn

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

// Keep selected credentials in memory. The same bounded native reader
// handles user-supplied ZIPs and these explicitly selected sibling files.
internal fun ContentResolver.vpnDocuments(files:List<Uri>):ByteArray {
    if(files.size !in 2..101) throw Problem("Выбери один .ovpn и связанные файлы.")
    val names=mutableSetOf<String>()
    val bytes=ByteArrayOutputStream()
    var left=Vault.MAX
    ZipOutputStream(bytes).use { zip ->
        for(uri in files) {
            if(uri.scheme!="content") throw Problem("Выбери документы через системный диалог.")
            val column=OpenableColumns.DISPLAY_NAME
            val name=query(uri,arrayOf(column),null,null,null)?.use {
                if(it.moveToFirst()) it.getString(it.getColumnIndexOrThrow(column)) else null
            } ?: throw Problem("Не удалось получить имя файла.")
            if(name.isBlank() || name.length>255 || name in listOf(".","..") ||
                name.any { it=='/' || it=='\\' || it.isISOControl() } || !names.add(name))
                throw Problem("Нужны файлы с разными именами из одного каталога.")
            val body=openInputStream(uri)?.use {Vault.readBounded(it,left)} ?: throw Problem("Файл недоступен.")
            try {
                left-=body.size
                zip.putNextEntry(ZipEntry(name))
                zip.write(body)
                zip.closeEntry()
            } finally {body.fill(0)}
        }
    }
    if(names.count { it.endsWith(".ovpn",true) }!=1)throw Problem("Выбери один .ovpn вместе с его сертификатами и ключами.")
    return bytes.toByteArray()
}
