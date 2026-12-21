package dev.hvpn

import java.io.ByteArrayOutputStream
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64
import org.junit.Assert.*
import org.junit.Test

class UpdateReleaseTest {
    private val pair=KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()
    private val key=Base64.getEncoder().encodeToString(pair.public.encoded)
    private val content="example apk".toByteArray()
    private val digest=MessageDigest.getInstance("SHA-256").digest(content).joinToString("") { "%02x".format(it) }
    private fun signed(version:String="1.2.3",size:Int=content.size):ByteArray {
        val text="hvpn-v1|$version|35|2|"+"0".repeat(64)+"|$size|$digest"
        val signature=Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update(text.toByteArray())
            sign()
        }
        return (text+"\n"+Base64.getEncoder().encodeToString(signature)+"\n").toByteArray()
    }

    @Test fun exactArtifact() {
        val release=UpdateRelease.parse(signed(),key)
        assertEquals(35,release.build)
        assertEquals(UpdateRelease.BASE+"download/v1.2.3/Hubble-VPN-Android-arm64.apk",release.url)
        val out=ByteArrayOutputStream()
        release.verify(content.inputStream(),out)
        assertArrayEquals(content,out.toByteArray())
        for(bytes in listOf(content.drop(1).toByteArray(),content+1.toByte(),content.reversedArray())) {
            val rejected=assertThrows(InvalidUpdate::class.java) { release.verify(bytes.inputStream()) }
            assertEquals(if(bytes.size==content.size) UpdateIssue.DIGEST else UpdateIssue.SIZE,rejected.issue)
        }
    }

    @Test fun rejectsForgeryAndMalformedMetadata() {
        val bad=signed().decodeToString().replace("|35|","|45|").toByteArray()
        for(data in listOf(bad,signed("../other"),signed(size=0),signed(size=Int.MAX_VALUE),ByteArray(4097))) {
            val rejected=assertThrows(InvalidUpdate::class.java) { UpdateRelease.parse(data,key) }
            assertEquals(UpdateIssue.MANIFEST,rejected.issue)
        }
        assertThrows(InvalidUpdate::class.java) { UpdateRelease.parse(signed(),UpdateReleaseTest().key) }
    }
}
