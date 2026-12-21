package dev.hvpn

import java.io.InputStream
import java.io.OutputStream
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

internal enum class UpdateIssue(val message:String) {
    MANIFEST("Не удалось проверить данные о версии или их подпись."),
    RESPONSE("GitHub вернул неожиданный ответ при загрузке. Повтори попытку."),
    SIZE("Размер APK не совпадает с указанным в релизе. Скачай файл заново."),
    DIGEST("Контрольная сумма APK не совпала. Скачай файл заново."),
    ARCHIVE("Android не смог прочитать APK. Скачай файл заново."),
    PACKAGE("Этот APK предназначен для другого приложения."),
    VERSION("Версия APK не соответствует обновлению. Проверь обновления заново."),
    CERTIFICATE("Android не предоставил сертификат подписи. Установка отменена."),
    SIGNER("Сертификат APK отличается от установленной версии. Установка отменена.")
}

internal class InvalidUpdate(val issue:UpdateIssue) : Exception(issue.message)

internal data class UpdateRelease(val version:String, val build:Int, val size:Long, val digest:String) {
    val url get() = BASE+"download/v$version/Hubble-VPN-Android-arm64.apk"

    // Only the GitHub project and the tag select an asset. No remote URLs or commands.
    companion object {
        const val BASE="https://github.com/hubbleDJ/hubble-vpn/releases/"
        const val LATEST=BASE+"latest/download/hvpn-update.txt"

        fun parse(bytes:ByteArray, publicKey:String):UpdateRelease {
            try {
                require(bytes.size<=4096 && bytes.all { it.toInt() in 0..127 })
                val lines=bytes.toString(Charsets.US_ASCII).split('\n')
                require(lines.size==3 && lines[2].isEmpty())
                val decoder=Base64.getDecoder()
                val key=KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decoder.decode(publicKey)))
                val verifier=Signature.getInstance("SHA256withECDSA")
                verifier.initVerify(key)
                verifier.update(lines[0].toByteArray(Charsets.US_ASCII))
                require(verifier.verify(decoder.decode(lines[1])))
                val fields=lines[0].split('|')
                require(fields.size==7 && fields[0]=="hvpn-v1")
                require(fields[1].matches(Regex("""[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}""")))
                val code=fields[2].toInt()
                val size=fields[5].toLong()
                require(code in 1..2100000000 && size in 1L..134217728L)
                require(fields[6].matches(Regex("[a-f0-9]{64}")))
                return UpdateRelease(fields[1],code,size,fields[6])
            } catch(_:Exception) { throw InvalidUpdate(UpdateIssue.MANIFEST) }
        }
    }

    fun verify(input:InputStream, output:OutputStream?=null, progress:(Int)->Unit={}) {
        val hash=MessageDigest.getInstance("SHA-256")
        val buf=ByteArray(65536)
        var received=0L
        var percent=-1
        while(true) {
            val n=input.read(buf)
            if(n<0)break
            received+=n
            if(received>size)throw InvalidUpdate(UpdateIssue.SIZE)
            hash.update(buf,0,n)
            output?.write(buf,0,n)
            val next=(received*100/size).toInt()
            if(percent!=next) { percent=next;progress(next) }
        }
        if(received!=size)throw InvalidUpdate(UpdateIssue.SIZE)
        if(hash.digest().joinToString("") { "%02x".format(it) }!=digest)
            throw InvalidUpdate(UpdateIssue.DIGEST)
    }
}
