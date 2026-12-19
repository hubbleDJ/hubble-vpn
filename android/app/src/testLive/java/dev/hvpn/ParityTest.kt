package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class ParityTest {
    @Test fun observationIntervalsIgnoreReconnectsAndMissingChecks() {
        val start=SessionStats().observe("one",1000,true,"192.0.2.1",2000)
        val same=start.observe("one",10000,true,"—",0)
        assertEquals(start,same)
        val other=same.observe("two",31000,true,"192.0.2.2",62000)
        assertEquals(30L,other.averageSeconds)
        assertEquals(60L,other.observationSeconds)
        assertEquals(1,other.ipChanges)
        val third=other.observe("three",91000,true,"192.0.2.3",61000)
        assertEquals(45L,third.averageSeconds)
        assertEquals(1,third.ipChanges)
        val disabled=third.observe("three",91000,false,null,0)
        assertNull(disabled.lastIP)
        assertEquals(0,disabled.ipChanges)
        assertEquals(2,disabled.switches)
    }

    @Test fun historyBudgetsAreIndependent() {
        val command=Event("test","","","",false)
        val rows=(List(450){command.copy(measurement=true)}+List(120){command}).boundedHistory()
        assertEquals(100,rows.count { !it.measurement })
        assertEquals(200,rows.count { it.measurement })
    }

    @Test fun iconAndDescriptionSurviveCopyAndDirectSelection() {
        assertEquals(30,profileSymbols.map {it.icon}.distinct().size)
        val p=Profile("id","Personal",profileIcon("leaf"),description="VPN")
        val g=Profile("general","Direct",profileIcon("cloud"),autoConnect=true)
        val data=Snapshot(profiles=listOf(p,g))
        val clone=data.duplicateProfile("id","clone","Copy").next.vpn.last()
        assertEquals("leaf",clone.iconKey)
        assertEquals(p.description,clone.description)
        val chosen=data.selected(setOf("general"))
        assertEquals(listOf(g),chosen.profiles)
        val merged=Snapshot(listOf(g.copy(icon=0,autoConnect=false))).merged(chosen)
        assertEquals(g,merged.profiles.single())
    }

    @Test fun replacingLocalSourceKeepsIndependentPolicy() {
        val old=Server("A",null,id="a")
        val library=Source("Shared",listOf(old),id="lib",libraryId="lib")
        val one=Profile("one","One",0,sources=listOf(library.copy(id="first",name="Alias",servers=listOf(old.copy(enabled=false)))))
        val two=Profile("two","Two",0,sources=listOf(library.copy(id="second",servers=listOf(old.copy(priority=8)))))
        val state=Snapshot(profiles=listOf(one,two),library=listOf(library))
        val replacement=Material("new")
        val materials=mutableMapOf("lib" to Material("old"))
        val new=library.copy(servers=listOf(old.copy(id="b")))
        val after=state.replaceSource("lib",new,"Changed","static",replacement,materials)
        assertEquals("Alias",after.vpn.first().sources.single().name)
        assertFalse(after.vpn.first().sources.single().servers.single().enabled)
        assertEquals(8,after.vpn.last().sources.single().servers.single().priority)
        assertTrue(listOf("first","second","lib").all {materials[it]==replacement})
        val busy=state.copy(profiles=listOf(one.copy(connected=true)))
        assertThrows(Problem::class.java) {busy.replaceSource("lib",new,"Changed","static",replacement,materials)}
    }
}
