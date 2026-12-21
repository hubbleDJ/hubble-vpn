package dev.hvpn

import android.app.Application
import android.content.Context
import android.os.Build
import androidx.test.platform.app.InstrumentationRegistry
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.KeyStore

// Exercise the real Android Keystore and the same input stream used by Nearby.
// Only temporary slots are used. No test writes the default catalog or key.
class CatalogRecoveryTest {
    private class TestApp(context:Context,val root:File):Application() {
        init { attachBaseContext(context) }
        override fun getNoBackupFilesDir()=root
        override fun getFilesDir()=root
        override fun getCacheDir()=root
        override fun getSharedPreferences(name:String,mode:Int)=super.getSharedPreferences("test-"+root.name,mode)
    }

    private fun sandbox(test:suspend (Application,CatalogStorage)->Unit) {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        check(Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("sdk") || Build.HARDWARE in setOf("ranchu","goldfish"))
        val root=Files.createTempDirectory(context.cacheDir.toPath(),"recover-").toFile()
        val app=TestApp(context,root)
        val storage=CatalogStorage.fresh(app)
        try {
            val original=Vault(app,storage)
            original.save(original.encode(Vault.emptyState(),emptyMap()))
            storage.activate()
            runBlocking { test(app,storage) }
        } finally {
            val current=CatalogStorage.current(app)
            if(current.directory!=storage.directory)current.discardUnpublished()
            storage.discardUnpublished()
            root.deleteRecursively()
        }
    }

    private fun packet(app:Application):ByteArray {
        val rules=Rules("lab","Lab",0,mapOf(Action.BLOCK to listOf("domain_suffix:example.org")))
        val snapshot=Snapshot(sets=listOf(rules))
        val bytes=Vault(app).encode(snapshot,emptyMap(),portable=true).toString().toByteArray()
        return Transfer.prepare(app,bytes,null,app.filesDir).use {it.input.readBytes()}
    }

    @Test fun unreadableCatalogRequiresManualRecovery()=sandbox { app,original ->
        val damaged=original.file.readFully().also { it[it.lastIndex]=(it.last()+1).toByte() }
        original.file.baseFile.writeBytes(damaged)
        val backend=Backend(app)
        assertNotNull(backend.sync().error)
        val stream=packet(app)
        assertTrue(runCatching {backend.syncInstall(stream.inputStream(),emptyMap())}.isFailure)
        val cancelled=backend.preview(stream.inputStream())
        assertTrue(cancelled.recovery)
        cancelled.discard()
        assertEquals(original.directory,CatalogStorage.current(app).directory)
        val incoming=backend.preview(stream.inputStream())
        val reply=incoming.commit(incoming.data.importRoots(),emptyMap())
        assertNull(reply.error)
        assertNotEquals(original.directory,CatalogStorage.current(app).directory)
        assertArrayEquals(damaged,original.file.readFully())
        val reopened=Vault(app).read(mutableMapOf())
        assertEquals(listOf("domain_suffix:example.org"),reopened.sets.single{it.name=="Lab"}[Action.BLOCK])
        assertFalse(backend.preview(stream.inputStream()).also {it.discard()}.recovery)
    }

    @Test fun retryNeverReplacesReadableData()=sandbox { app,original ->
        val old=original.file.readFully()
        original.file.baseFile.writeBytes(ByteArray(8))
        val backend=Backend(app)
        val incoming=backend.preview(packet(app).inputStream())
        assertTrue(incoming.recovery)
        original.file.baseFile.writeBytes(old)
        val reply=incoming.commit(incoming.data.importRoots(),emptyMap())
        assertNotNull(reply.error)
        assertNull(backend.sync().error)
        assertArrayEquals(old,original.file.readFully())
        assertEquals(original.directory,CatalogStorage.current(app).directory)
    }

    @Test fun readingCannotGenerateAReplacementKey()=sandbox { app,original ->
        val keys=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        val alias="hvpn.catalog.v1."+original.directory.name.removePrefix("catalog-")
        val bytes=original.file.readFully()
        assertTrue(keys.containsAlias(alias))
        keys.deleteEntry(alias)
        val error=runCatching { Vault(app).read(mutableMapOf()) }.exceptionOrNull()
        assertEquals(CatalogIssue.KEY,(error as CatalogUnavailable).issue)
        assertFalse(keys.containsAlias(alias))
        assertArrayEquals(bytes,original.file.readFully())
    }

    @Test fun nearbyTransferAfterFailedRead()=sandbox { app,original ->
        val sender=TestApp(app,File(app.cacheDir,"sender").apply {mkdir()})
        val rules=List(10){i->
            Rules("route-$i","Lab $i",0,mapOf(Action.BLOCK to List(400){n->
                "domain_suffix:blocked-$n.group-$i.example.org"
            }))
        }
        val selected=Snapshot(listOf(Vault.general.copy(route=rules.first().id)),sets=rules)
        val broken=original.file.readFully().copyOf(32)
        original.file.baseFile.writeBytes(broken)
        val receiver=Backend(app)
        assertNotNull(receiver.sync().error)
        val preview=CompletableDeferred<ImportPreview>()
        withTimeout(30000) {
            val invitation=CompletableDeferred<Invitation>()
            val code=CompletableDeferred<String>()
            launch {
                Nearby(app).exchange(receiver,null,null,{invitation.complete(it)},{error("unexpected retry")},{error("unexpected rebind")},{
                    code.complete(it.code)
                    false
                },{}) { data,_->preview.complete(checkNotNull(data)) }
            }
            val ticket=invitation.await()
            Nearby(sender).exchange(Backend(sender),Destination(ticket.qr),selected,{},{},{error("unexpected rebind")},{
                check(code.await()==it.code)
                false
            },{}) { _,_-> }
        }
        val incoming=preview.await()
        assertTrue(incoming.recovery)
        assertNull(incoming.commit(incoming.data.importRoots(),emptyMap()).error)
        val reopened=Vault(app).read(mutableMapOf())
        assertTrue(CatalogStorage.current(app).file.baseFile.length()>131072)
        // Direct routing also has a private copy of its block list.
        assertEquals(rules.flatMap {it[Action.BLOCK]}.toSet(),reopened.sets.flatMap {it[Action.BLOCK]}.toSet())
        assertEquals(400,reopened.count(reopened.profiles.single { it.direct }))
        assertArrayEquals(broken,original.file.readFully())
    }

    @Test fun nearbyRebindAfterReceiverReset()=sandbox { app,_ ->
        // Different app directories simulate a receiver before and after a reset.
        val previous=TestApp(app,File(app.cacheDir,"previous").apply {mkdir()})
        val sender=TestApp(app,File(app.cacheDir,"outgoing").apply {mkdir()})
        val backend=Backend(sender)
        val outgoing=Nearby(sender)
        val selected=Snapshot(sets=listOf(Rules("lab","Lab",0,mapOf(Action.BLOCK to listOf("domain_suffix:example.org")))))
        suspend fun transfer(to:Application,saved:Destination?,rebind:Boolean)=withTimeout(30000) {
            val ready=CompletableDeferred<Invitation>()
            val waiting=CompletableDeferred<Unit>()
            val code=CompletableDeferred<String>()
            var offered=false
            var received=false
            val receiver=launch {
                Nearby(to).exchange(Backend(to),null,null,ready={ready.complete(it)},
                    awaitPairing={waiting.complete(Unit)},offerRebind={error("unexpected receiver prompt")},
                    approve={
                        check(it.rebind==rebind)
                        code.complete(it.code)
                        true
                    },progress={}) { data,failed ->
                    check(!failed && data!=null)
                    received=data.data.sets.map { it[Action.BLOCK] }==selected.sets.map { it[Action.BLOCK] }
                    data.discard()
                }
            }
            val invitation=ready.await()
            val dest=saved ?: Destination(invitation.qr)
            outgoing.exchange(backend,dest,selected,ready={},awaitPairing={error("unexpected listener")},
                offerRebind={
                    check(rebind && !offered)
                    waiting.await()
                    check(outgoing.devices().single()==saved)
                    offered=true
                    true
                },approve={
                    check(it.rebind==rebind && it.code==code.await())
                    check(it.trusted==(saved!=null && !rebind))
                    true
                },progress={}) { _,failed -> check(!failed) }
            receiver.join()
            check(received) { "Selected rules were not received" }
            check(offered==rebind) { "Incorrect sender prompt" }
            check(waiting.isCompleted==rebind) { "Incorrect receiver prompt" }
        }
        transfer(previous,null,false)
        val original=outgoing.devices().single()
        transfer(app,original,true)
        val current=outgoing.devices().single()
        check(current.pin!=original.pin)
        check(backend.autoSync.plan(current.pin).mode=="off")
        transfer(app,current,false)
    }

    @Test fun legacyV1AndChunkBoundaries()=sandbox { app,original ->
        val keys=KeyStore.getInstance("AndroidKeyStore").apply {load(null)}
        val key=keys.getKey("hvpn.catalog.v1."+original.directory.name.removePrefix("catalog-"),null)
        val old=javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        old.init(javax.crypto.Cipher.ENCRYPT_MODE,key)
        val plain=Vault(app).encode(Vault.emptyState(),emptyMap()).toString().toByteArray()
        val encrypted=old.doFinal(plain)
        original.file.baseFile.writeBytes(old.iv+encrypted)
        assertEquals("general",Vault(app).read(mutableMapOf()).profiles.single().id)
        for(size in listOf(16368,16384,16385,131072,200000,1200000)) {
            val data=ByteArray(size) { (it*31).toByte() }
            original.write(original.file,data,null)
            assertEquals(size+28L,original.file.baseFile.length())
            assertArrayEquals(data,CatalogStorage.current(app).read(original.file,null))
            original.write(original.journal,data,"events".toByteArray())
            assertArrayEquals(data,original.read(original.journal,"events".toByteArray()))
            assertTrue(runCatching {original.read(original.journal,null)}.isFailure)
        }
    }

    @Test fun largeSharedSourceRoundTrip()=sandbox { app,original ->
        val nodes=(1..500).map { Server("Lab $it",null,id="node-$it") }
        val source=Source("Lab",nodes,id="source",libraryId="source")
        val binding=source.copy(id="ref",servers=nodes.map { it.copy(enabled=it.id!="node-1",priority=8) })
        val snapshot=Snapshot(listOf(Profile("lab","Lab",0,sources=listOf(binding))),library=listOf(source))
        val payload=Material("x".repeat(200_000))
        val vault=Vault(app)
        vault.save(vault.encode(snapshot,mapOf("source" to payload,"ref" to payload)))
        val materials=mutableMapOf<String,Material>()
        val reopened=Vault(app).read(materials)
        assertEquals(binding.servers,reopened.vpn.single().sources.single().servers)
        assertEquals(payload,materials["ref"])
        val old=original.file.readFully()
        val broken=vault.encode(snapshot.copy(library=emptyList()),mapOf("ref" to payload))
        assertTrue(runCatching {vault.save(broken)}.isFailure)
        assertArrayEquals(old,original.file.readFully())
    }
}
