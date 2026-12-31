package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class SyncSelectionTest {
    private val shared=Source("Shared",emptyList(),id="shared",libraryId="shared")
    private val work=Profile("work","Work",0,route="private",sources=listOf(
        shared.copy(id="w1"),shared.copy(id="w2",libraryId="corp")),archive=listOf(shared.copy(id="old")))
    private val home=Profile("home","Home",0,route="rules",sources=listOf(shared.copy(id="h1")))
    private val data=Snapshot(listOf(work,home),listOf(
        Rules("private","Private",0,mapOf(Action.VIA to listOf("geoip:corp"))),
        Rules("rules","Public",0,mapOf(Action.VIA to listOf("geoip:home")))),
        library=listOf(shared,shared.copy(id="corp"),shared.copy(id="free")),
        geoNames=mapOf("geoip:corp" to "Office","geoip:home" to "Local"),
        network=NetworkSettings(),databases=true,stored=listOf(Stored("other","Original","openvpn",emptySet())))
    private val ids=setOf("p:work")
    private val tv=SyncPlan("except",ids,data.syncRows().dependencies(ids))

    @Test fun tvDoesNotReceivePrivateDependencies() {
        val chosen=data.syncSelection(tv)
        assertEquals(listOf(home),chosen.profiles)
        assertEquals(setOf("shared","free","h1","rules","geoip:home",SETTINGS_ID),chosen.items())
        val detached=data.copy(profiles=listOf(work.copy(sources=emptyList(),route=null),home))
        assertEquals(chosen.items(),detached.syncSelection(tv).items())
        assertThrows(Problem::class.java){ data.copy(profiles=listOf(home)).syncSelection(tv) }
    }
    @Test fun networkFiltersTravelOnlyWithSelectedProfiles() {
        val office=KnownNetwork("Work",ssid="Private")
        val media=KnownNetwork("Room",ssid="Screen")
        val source=data.copy(profiles=listOf(
            work.copy(networkFilters=listOf(NetworkFilter(office))),
            home.copy(networkFilters=listOf(NetworkFilter(media,true)))
        )).withNetworks()
        val exported=source.syncSelection(tv)
        assertTrue(exported.knownNetworks.isEmpty())
        val receiver=Snapshot(listOf(Profile("general","Общий",0)),knownNetworks=listOf(media.copy(name="Existing")))
        val merged=receiver.merged(exported).withNetworks()
        assertEquals(receiver.knownNetworks,merged.knownNetworks)
        assertEquals(NetworkFilter(receiver.knownNetworks.first(),true),merged.vpn.single().networkFilters.single())
    }

    @Test fun hiddenArchiveBindingsAreNotStandaloneSources() {
        val old=data.stored.single()
        for(deps in listOf(null,setOf("s:free"))) {
            val archive=data.copy(stored=listOf(old.copy(dependencies=deps)))
            assertFalse(archive.syncSelection(tv).items().contains("free"))
            assertTrue(archive.syncSelection(SyncPlan("all")).items().contains("free"))
            assertEquals(setOf("other"),archive.syncSelection(SyncPlan("only",setOf("x:other"))).items())
        }
    }

    @Test fun repeatedDirectUpdatesKeepExistingBlocksWithoutDuplicateSets() {
        fun state(id:String,rule:String)=Snapshot(listOf(Profile("general","Общий",0,route=id)),
            listOf(Rules(id,"Общий",0,mapOf(Action.BLOCK to listOf(rule)))))
        val local=state("local","domain:a.example")
        val merged=local.merged(state("one","domain:b.example"),true)
            .merged(state("two","domain:b.example"),true)
        assertEquals(listOf("domain:a.example","domain:b.example"),merged.sets.single()[Action.BLOCK])
        assertEquals("local",merged.profiles.single().route)
    }

    @Test fun automaticInclusionAndExplicitSelection() {
        val more=data.copy(profiles=data.profiles+Profile("added","New",0))
        assertTrue("added" in more.syncSelection(tv).items())
        assertEquals(more.items(),more.syncSelection(SyncPlan("all",databases=true)).items())
        assertFalse(more.syncSelection(SyncPlan("all")).databases)
        assertEquals(setOf("shared","corp","w1","w2","old","private","geoip:corp"),
            more.syncSelection(SyncPlan("only",ids)).items())
        assertEquals(setOf("shared"),data.syncSelection(SyncPlan("only",setOf("s:shared"))).items())
    }
}
