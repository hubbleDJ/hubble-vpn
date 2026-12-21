package dev.hvpn

import java.io.File
import java.io.FileNotFoundException
import java.io.IOException
import java.io.RandomAccessFile
import java.net.HttpURLConnection
import java.net.URL
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLPeerUnverifiedException
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive

// Start at the stable release URL on every attempt. GitHub's redirected
// asset URLs can expire. Never persist them or forward credentials.
internal fun githubConnection(address:String, offset:Long=0,
                              open:(URL)->HttpURLConnection={ it.openConnection() as HttpsURLConnection }):HttpURLConnection {
    var url=URL(address)
    repeat(5) {
        if(url.protocol!="https" || url.host !in setOf("github.com","release-assets.githubusercontent.com",
                "objects.githubusercontent.com") || url.userInfo!=null || url.port !in setOf(-1,443))throw InvalidUpdate(UpdateIssue.RESPONSE)
        val connection=open(url)
        try {
            connection.instanceFollowRedirects=false
            connection.useCaches=false
            connection.connectTimeout=15000
            connection.readTimeout=25000
            connection.setRequestProperty("Accept-Encoding","identity")
            if(offset>0)connection.setRequestProperty("Range","bytes=$offset-")
            when(connection.responseCode) {
                301,302,303,307,308 -> url=URL(url,connection.getHeaderField("Location") ?: throw InvalidUpdate(UpdateIssue.RESPONSE))
                else -> return connection
            }
        } catch(e:Exception) {
            connection.disconnect()
            throw e
        }
        connection.disconnect()
    }
    throw InvalidUpdate(UpdateIssue.RESPONSE)
}

internal class DownloadInterrupted(cause:IOException):IOException(cause)
private class ResetPartial:Exception()

// Only connection and input errors are retryable. Disk errors must not
// trigger a loop that keeps downloading the same bytes.
private inline fun <T> network(block:()->T):T = try {
    block()
} catch(e:IOException) {
    if(e is SSLHandshakeException || e is SSLPeerUnverifiedException || e is FileNotFoundException)throw e
    throw DownloadInterrupted(e)
}

internal class UpdateDownload(
    private val target:UpdateRelease,
    folder:File,
    private val connect:(Long)->HttpURLConnection={ githubConnection(target.url,it) },
    private val pause:suspend (Long)->Unit={ delay(it) }
) {
    // The digest in the signed manifest identifies the exact bytes across launches.
    val partial=File(folder,"update-"+target.digest+".part.apk")

    suspend fun run(report:suspend (percent:Int,retrySeconds:Int)->Unit):File {
        val delays=listOf(1,2,4,8,16,30)
        var retries=0
        var reset=false
        RandomAccessFile(partial,"rw").use { file ->
            // A second window must not append to an in-progress transfer.
            if(file.channel.tryLock()==null)throw IOException("Update already in progress")
            if(file.length()>target.size)file.setLength(0)
            while(true) {
                currentCoroutineContext().ensureActive()
                val offset=file.length()
                try {
                    if(offset<target.size)receive(file,offset,report)
                    currentCoroutineContext().ensureActive()
                    // Hash the entire file, including any bytes from a previous run.
                    try {
                        partial.inputStream().use { target.verify(it) }
                    } catch(e:InvalidUpdate) {
                        file.setLength(0)
                        if(offset==0L || reset)throw e
                        reset=true
                        continue
                    }
                    return partial
                } catch(e:InvalidUpdate) {
                    file.setLength(0)
                    throw e
                } catch(e:ResetPartial) {
                    if(offset==0L || reset)throw InvalidUpdate(UpdateIssue.RESPONSE)
                    file.setLength(0)
                    reset=true
                } catch(e:DownloadInterrupted) {
                    currentCoroutineContext().ensureActive()
                    if(file.length()==target.size)continue
                    if(retries==delays.size)throw e
                    val seconds=delays[retries++]
                    report(percent(file.length()),seconds)
                    pause(seconds*1000L)
                }
            }
        }
    }

    private fun percent(n:Long)=(n*100/target.size).toInt()

    private suspend fun receive(file:RandomAccessFile, offset:Long, report:suspend (Int,Int)->Unit) {
        report(percent(offset),0)
        val connection=network { connect(offset) }
        try {
            val status=network { connection.responseCode }
            when(status) {
                200 -> {
                    // Range ignored. Only a complete new representation may replace the prefix.
                    if(connection.getHeaderField("Content-Range")!=null)throw InvalidUpdate(UpdateIssue.RESPONSE)
                }
                206 -> {
                    val expected="bytes $offset-"+(target.size-1)+"/"+target.size
                    if(offset==0L || !expected.equals(connection.getHeaderField("Content-Range"),true))throw ResetPartial()
                }
                416 -> throw ResetPartial()
                404 -> throw FileNotFoundException()
                408,429,in 500..599 -> throw DownloadInterrupted(IOException("HTTP $status"))
                else -> throw IOException("HTTP $status")
            }
            val start=if(status==206)offset else 0L
            val encoding=connection.contentEncoding
            if(encoding!=null && !encoding.equals("identity",true))throw InvalidUpdate(UpdateIssue.RESPONSE)
            if(connection.contentLengthLong>target.size-start)throw InvalidUpdate(UpdateIssue.SIZE)
            network { connection.inputStream }.use { stream ->
                if(start!=offset) {
                    file.setLength(0)
                    report(0,0)
                }
                file.seek(start)
                var position=start
                val buffer=ByteArray(65536)
                val context=currentCoroutineContext()
                while(position<target.size) {
                    context.ensureActive()
                    val n=network { stream.read(buffer) }
                    if(n<0)throw DownloadInterrupted(IOException("Incomplete update"))
                    if(position+n>target.size)throw InvalidUpdate(UpdateIssue.SIZE)
                    file.write(buffer,0,n)
                    val before=percent(position)
                    position+=n
                    if(percent(position)!=before)report(percent(position),0)
                }
                if(network { stream.read() }!=-1) {
                    throw InvalidUpdate(UpdateIssue.SIZE)
                }
            }
        } finally { connection.disconnect() }
    }
}
