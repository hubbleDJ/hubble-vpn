package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class SourceRemovalTest {
    private val node=Server("One",123,id="A")
    private val main=Source("main",listOf(node),id="url",refreshable=true)
    private val reserve=Source("reserve",listOf(node.copy(id="B")),id="key")
    private val personal=Profile("personal","Личный",0,connected=true,route="r",
        sources=listOf(main,reserve),server=node.name,activeNodeId=node.id)
    private val rules=Rules("r","Маршруты",0,mapOf(Action.VIA to listOf("geoip:ru")))
    private val copy=Profile("copy","Копия",0,sources=listOf(main.copy(id="url2")))
    private fun catalog(p:Profile=personal)=Snapshot(listOf(p,copy,Profile("general","Общий",0)),listOf(rules),running=true)
    private val remove=SourceRemoval("personal",1,"key","reserve")

    @Test fun removesOnlyRequestedSourceDuringConnection() {
        val original=catalog()
        val reply=remove.applyTo(original)
        assertNull(reply.error)
        assertEquals(catalog(personal.copy(sources=listOf(main))),reply.state)
        assertEquals(2,original.profiles.first().sources.size)
        assertEquals(copy,reply.state.profiles[1])
    }
    @Test fun protectsCurrentSessionAndFailedProfile() {
        for(p in listOf(personal.copy(activeNodeId="B"),personal.copy(connected=false,failed=true))) {
            val current=catalog(p)
            val reply=remove.applyTo(current)
            assertNotNull(reply.error)
            assertSame(current,reply.state)
        }
    }
    @Test fun anotherEnabledSubscriptionCanKeepTheSameServer() {
        val shared=personal.copy(sources=listOf(main,reserve.copy(servers=listOf(node))))
        assertNull(remove.applyTo(catalog(shared)).error)
        assertNotNull(remove.applyTo(catalog(shared.copy(sources=listOf(main.copy(enabled=false),shared.sources[1])))).error)
        assertNull(remove.applyTo(catalog(personal.copy(sources=listOf(main,reserve.copy(enabled=false))))).error)
    }
    @Test fun lastSourceKeepsRulesAndProfile() {
        val p=personal.copy(sources=listOf(main),connected=false,activeNodeId=null)
        val reply=SourceRemoval(p.id,0,main.id,main.name).applyTo(catalog(p))
        assertNull(reply.error)
        assertEquals(catalog(p.copy(sources=emptyList())),reply.state)
    }
    @Test fun rejectsStaleSelectionButIgnoresPingChanges() {
        val updated=reserve.copy(servers=listOf(node.copy(id="B",latency=77)))
        assertNull(remove.applyTo(catalog(personal.copy(sources=listOf(main,updated)))).error)
        for(stale in listOf(remove.copy(index=0),remove.copy(sourceId="gone"),remove.copy(name="old"),
            remove.copy(profileId="general"),remove.copy(profileId="missing"))) {
            assertNotNull(stale.applyTo(catalog()).error)
        }
    }
    @Test fun equalDemoRowsAreNotRemovedTogether() {
        val demo=main.copy(id="")
        val current=catalog(personal.copy(connected=false,sources=listOf(demo,demo)))
        val reply=SourceRemoval("personal",1,"",demo.name).applyTo(current)
        assertEquals(listOf(demo),reply.state.profiles.first().sources)
    }
}
