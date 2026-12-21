package dev.hvpn

import android.app.Application
import android.os.UserManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

internal enum class CatalogIssue(val description:String) {
    LOCKED("Разблокируй устройство и открой Hubble VPN снова."),
    KEY("Android не предоставил ключ от местных профилей."),
    DATA("Не удалось расшифровать местные профили."),
    FORMAT("Не удалось прочитать структуру местных профилей."),
    IO("Не удалось прочитать хранилище профилей.")
}

internal class CatalogUnavailable(val issue:CatalogIssue):Exception()

// Existing installations stay on the original paths and key. Only a confirmed
// recovery creates a separate slot. Its UUID is local and never comes from an import.
internal class CatalogStorage private constructor(private val app:Application,private val slot:String?) {
    val directory=if(slot==null)app.noBackupFilesDir else File(app.noBackupFilesDir,"catalog-$slot")
    private val alias="hvpn.catalog.v1"+(slot?.let { ".$it" } ?: "")
    val file=AtomicFile(File(directory,"catalog.v1"))
    val journal=AtomicFile(File(directory,"events.v1"))
    val exists get()=file.baseFile.exists() || File(file.baseFile.path+".bak").exists()

    private fun key(create:Boolean):SecretKey {
        try {
            val store=KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            (store.getKey(alias,null) as? SecretKey)?.let {return it}
            // A temporarily unavailable key must never be replaced on read,
            // during journal updates or while an encrypted catalog exists.
            if(!create || exists || store.containsAlias(alias))throw CatalogUnavailable(CatalogIssue.KEY)
            return KeyGenerator.getInstance("AES","AndroidKeyStore").run {
                init(KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build())
                generateKey()
            }
        } catch(_:Exception) { throw CatalogUnavailable(CatalogIssue.KEY) }
    }

    // Android 9 Keystore can silently drop output from large single doFinal
    // calls. Feed bounded inputs to one GCM operation, including on legacy reads.
    // Keep all output private until doFinal has authenticated the entire record.
    private fun crypt(cipher:Cipher,input:ByteArray,encrypt:Boolean):ByteArray {
        val output=ByteArray(if(encrypt)input.size+28 else input.size-28)
        var written=0
        var offset=if(encrypt)0 else 12
        fun append(chunk:ByteArray?) {
            if(chunk==null)return
            try {
                if(chunk.size>output.size-written)throw CatalogUnavailable(CatalogIssue.DATA)
                chunk.copyInto(output,written)
                written+=chunk.size
            } finally { if(!encrypt)chunk.fill(0) }
        }
        try {
            if(encrypt)append(cipher.iv.also {check(it.size==12)})
            val chunkSize=16*1024
            while(input.size-offset>chunkSize) {
                append(cipher.update(input,offset,chunkSize))
                offset+=chunkSize
            }
            append(cipher.doFinal(input,offset,input.size-offset))
            if(written!=output.size)throw CatalogUnavailable(CatalogIssue.DATA)
            return output
        } catch(e:Exception) {
            output.fill(0)
            throw e
        }
    }

    private fun decrypt(bytes:ByteArray,tag:ByteArray?):ByteArray {
        if(bytes.size<28)throw CatalogUnavailable(CatalogIssue.DATA)
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE,key(false),GCMParameterSpec(128,bytes,0,12))
        if(tag!=null)cipher.updateAAD(tag)
        return try { crypt(cipher,bytes,false) }
        catch(_:java.security.GeneralSecurityException){throw CatalogUnavailable(CatalogIssue.DATA)}
    }

    fun read(target:AtomicFile,tag:ByteArray?)=decrypt(target.readFully(),tag)

    fun write(target:AtomicFile,plain:ByteArray,tag:ByteArray?) {
        val cipher=Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE,key(target===file))
        if(tag!=null)cipher.updateAAD(tag)
        val bytes=crypt(cipher,plain,true)
        if(target===file) {
            // Check a fresh Keystore lookup and the actual v1 framing before
            // replacing the last readable catalog, also on vendor TV firmware.
            val checkBytes=decrypt(bytes,null)
            try { check(checkBytes.contentEquals(plain)) } finally {checkBytes.fill(0)}
        }
        val out=target.startWrite()
        try {
            out.write(bytes)
            target.finishWrite(out)
        } catch(e:Exception) { target.failWrite(out);throw e }
    }

    fun activate() {
        val pointer=File(app.noBackupFilesDir,POINTER)
        val tmp=File(directory,"activate")
        tmp.outputStream().use { out->out.write(checkNotNull(slot).toByteArray());out.fd.sync() }
        Files.move(tmp.toPath(),pointer.toPath(),StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING)
    }

    fun discardUnpublished() {
        check(slot!=null)
        directory.deleteRecursively()
        runCatching { KeyStore.getInstance("AndroidKeyStore").apply { load(null);deleteEntry(alias) } }
    }

    companion object {
        private const val POINTER="catalog.active"
        fun current(app:Application):CatalogStorage {
            if(!app.getSystemService(UserManager::class.java).isUserUnlocked)throw CatalogUnavailable(CatalogIssue.LOCKED)
            val pointer=File(app.noBackupFilesDir,POINTER)
            val slot=if(pointer.exists())pointer.readText().also {
                if(it.length!=36 || runCatching {UUID.fromString(it).toString()}.getOrNull()!=it)throw IOException()
            } else null
            val storage=CatalogStorage(app,slot)
            if(slot!=null && !storage.exists)throw IOException()
            return storage
        }
        fun fresh(app:Application):CatalogStorage {
            val storage=CatalogStorage(app,UUID.randomUUID().toString())
            if(!storage.directory.mkdir())throw IOException()
            return storage
        }
    }
}
