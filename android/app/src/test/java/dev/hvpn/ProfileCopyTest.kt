package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class ProfileCopyTest {
    private val direct = Profile("general","Общий",0)
    private val node = Server("One",321,"old",enabled=false,priority=7,id="stable")
    private val list = Source("List",listOf(node),id="url",refreshable=true)
    private val original = Profile("a","Личный",1,connected=true,latency=90,route="r",
        sources=listOf(list,list.copy(id="manual",enabled=false,refreshable=false)),
        server="One",received="1 МБ",archive=listOf(list.copy(id="old")),all=true)
    private val rules = Rules("r","Общие",2,mapOf(
        Action.VIA to listOf("domain_suffix:example.com"), Action.IGNORE to listOf("geoip:ru"),
        Action.BLOCK to listOf("domain:ads.example.org")))
    private val state = Snapshot(listOf(original,direct),listOf(rules),running=true)

    @Test fun independentSourcesAndRules() {
        val plan=state.duplicateProfile("a","b","Тест")
        val next=plan.next
        val clone=next.profiles[1]
        assertEquals(listOf("a","b","general"),next.profiles.map { it.id })
        assertEquals(original,next.profiles.first())
        assertTrue(next.running)
        assertEquals(listOf(original),next.active)
        assertTrue(clone.all)
        assertNull(clone.latency)
        assertEquals("—",clone.received)
        assertEquals("—",clone.server)
        val ids=(clone.sources+clone.archive).map { it.id }
        assertEquals(3,ids.toSet().size)
        assertEquals(listOf("url","manual","old"),ids.map { plan.sourceOrigins[it] })
        assertTrue(ids.none { it in plan.sourceOrigins.values })
        assertTrue(clone.sources[0].refreshable)
        assertFalse(clone.sources[1].enabled)
        assertEquals(node.copy(error=null,latency=null),clone.sources.first().servers.single())
        val copied=next.sets.single { it.id==clone.route }
        assertNotEquals(rules.id,copied.id)
        assertEquals("Тест",copied.name)
        assertEquals(rules.entries,copied.entries)
        assertEquals(2,copied.replace(Action.VIA,emptyList()).count)
        assertEquals(3,next.count(original))
    }

    @Test fun defaultRouteAndUniqueNames() {
        val source=original.copy(route=null,all=false)
        val base=state.copy(profiles=listOf(source,direct))
        val next=base.duplicateProfile("a","b","Личный · копия").next
        assertNull(next.profiles[1].route)
        assertEquals(state.sets,next.sets)
        assertEquals("Личный · копия 2",copyName("Личный",next.profiles.map { it.name }))
        assertTrue(copyName("П".repeat(90),emptyList()).length<=80)
        assertNotNull(next.copyError("a","  личный "))
        assertNotNull(next.copyError("a"," "))
        assertNotNull(next.copyError("general","Другой"))
        assertNotNull(next.copyError("missing","Другой"))
        assertTrue(runCatching { next.duplicateProfile("a","b","Другое") }.isFailure)
    }
}
