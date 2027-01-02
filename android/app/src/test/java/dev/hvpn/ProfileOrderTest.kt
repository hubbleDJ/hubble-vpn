package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class ProfileOrderTest {
    private val a=Profile("a","A",0,connected=true,latency=42,route="test")
    private val b=Profile("b","B",0)
    private val c=Profile("c","C",0)
    private val general=Profile("general","Общий",0)
    private val snapshot=Snapshot(listOf(a,b,c,general),running=true)

    @Test fun movesToRequestedPositionInBothDirections() {
        val moved=snapshot.reorderProfile("a","c")!!
        assertEquals(snapshot.copy(profiles=listOf(b,c,a,general)),moved)
        assertEquals(snapshot,moved.reorderProfile("a","b"))
        assertEquals(listOf(a,c,b,general),snapshot.reorderProfile("b","c")!!.profiles)
    }

    @Test fun keepsLatestProfileStateAndIgnoresStaleOrLockedTargets() {
        val refreshed=a.copy(latency=123)
        val current=snapshot.copy(profiles=listOf(refreshed,b,c,general))
        assertSame(refreshed,current.reorderProfile("a","b")!!.profiles[1])
        for (invalid in listOf("missing","general","a")) {
            assertNull(current.reorderProfile("a",invalid))
            assertNull(current.reorderProfile(invalid,"a"))
        }
    }

    @Test fun crossesVariableRowMidpointsAndStopsAtListEdges() {
        val heights=listOf(80,100,60)
        assertEquals(0,dropIndex(heights,0,49f))
        assertEquals(1,dropIndex(heights,0,50f))
        assertEquals(2,dropIndex(heights,0,130f))
        assertEquals(1,dropIndex(heights,2,-50f))
        assertEquals(0,dropIndex(heights,2,-140f))
        assertEquals(0,dropIndex(heights,0,-500f))
        assertEquals(2,dropIndex(heights,2,500f))
    }
}
