package dev.hvpn

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class UpdateDownloadTest {
    @get:Rule val temp=TemporaryFolder()
    private val bytes=ByteArray(240013) { (it%251).toByte() }
    private val digest=MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
    private val target=UpdateRelease("1.2.3",42,bytes.size.toLong(),digest)
    private val requests=mutableListOf<Long>()
    private val waits=mutableListOf<Long>()
    private val prefix=70013
    private val tail=bytes.copyOfRange(prefix,bytes.size)
    private val range="bytes $prefix-"+(bytes.size-1)+"/"+bytes.size

    private class Response(val code:Int, data:ByteArray=byteArrayOf(), val range:String?=null,
                           val redirect:String?=null, val broken:Boolean=false):
        HttpURLConnection(URL("https://github.com/")) {
        private val stream=object:ByteArrayInputStream(data) {
            override fun read(buffer:ByteArray,off:Int,len:Int):Int {
                if(broken && available()==0)throw IOException("connection lost")
                return super.read(buffer,off,len)
            }
        }
        override fun getResponseCode()=code
        override fun getHeaderField(name:String)=when(name) {
            "Location" -> redirect
            "Content-Range" -> range
            else -> null
        }
        override fun getInputStream()=stream
        override fun disconnect() {}
        override fun connect() {}
        override fun usingProxy()=false
    }

    private fun download(vararg replies:Response):UpdateDownload {
        val queue=replies.iterator()
        return UpdateDownload(target,temp.root,{ offset ->
            requests+=offset
            githubConnection(target.url,offset) { queue.next() }
        },{ waits+=it })
    }
    private fun receive(job:UpdateDownload):File=runBlocking { job.run { _,_-> } }

    @Test fun resumesAfterSocketLossAndRedirect() {
        val redirect=Response(302,redirect="https://release-assets.githubusercontent.com/asset")
        val second=Response(206,tail,range)
        val file=receive(download(Response(200,bytes.copyOf(prefix),broken=true),redirect,second))
        assertEquals(listOf(0L,prefix.toLong()),requests)
        assertEquals(listOf(1000L),waits)
        for(connection in listOf(redirect,second)) {
            assertEquals("bytes=$prefix-",connection.getRequestProperty("Range"))
            assertEquals("identity",connection.getRequestProperty("Accept-Encoding"))
        }
        assertArrayEquals(bytes,file.readBytes())
    }

    @Test fun survivesRetryBudgetAndNewInstance() {
        val transfer=download(Response(200,bytes.copyOf(prefix)),*Array(6) { Response(503) })
        assertThrows(DownloadInterrupted::class.java) { receive(transfer) }
        assertEquals(listOf(1000L,2000L,4000L,8000L,16000L,30000L),waits)
        assertEquals(prefix.toLong(),transfer.partial.length())
        assertArrayEquals(bytes,receive(download(Response(206,tail,range))).readBytes())
        assertEquals(prefix.toLong(),requests.last())
        assertArrayEquals(bytes,receive(download()).readBytes())
        assertNotEquals(transfer.partial,UpdateDownload(target.copy(digest="0".repeat(64)),temp.root).partial)
    }

    @Test fun ignoredRangeReplacesPrefix() {
        val transfer=download(Response(200,bytes))
        transfer.partial.writeBytes(bytes.copyOf(prefix))
        assertArrayEquals(bytes,receive(transfer).readBytes())
        assertEquals(listOf(prefix.toLong()),requests)
    }

    @Test fun invalidRangeOrDamagedPrefixForcesCleanDownload() {
        for(reply in listOf(Response(416),Response(206,tail,"bytes 1-50/51"),Response(206,tail,range))) {
            requests.clear()
            val transfer=download(reply,Response(200,bytes))
            transfer.partial.writeBytes(ByteArray(prefix))
            assertArrayEquals(bytes,receive(transfer).readBytes())
            assertEquals(listOf(prefix.toLong(),0L),requests)
        }
    }

    @Test fun noInvalidFileAndNoUntrustedRedirect() {
        for(reply in listOf(Response(200,bytes.reversedArray()),Response(200,bytes+1.toByte()),
            Response(302,redirect="https://example.org/test"), Response(206,tail,range))) {
            val transfer=download(reply)
            assertThrows(InvalidUpdate::class.java) { receive(transfer) }
            assertEquals(0L,transfer.partial.length())
        }
        assertTrue(waits.isEmpty())
    }
}
