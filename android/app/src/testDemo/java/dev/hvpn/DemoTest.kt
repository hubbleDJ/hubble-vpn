package dev.hvpn

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test

class DemoTest {
    private val client=Backend()
    private val initial=client.initial()
    @Test fun totalsAndPriority() {
        assertEquals("general",initial.profiles.last().id)
        assertEquals(4,initial.vpn.size)
        assertEquals(2,initial.active.size)
        assertEquals(454,initial.average)
        assertEquals(1043,initial.profiles.sumOf {initial.count(it)})
        assertEquals(listOf(194,192,498),initial.sets.map { it.count })
    }
    @Test fun pingChangesOnlySelectedNode() = runBlocking {
        val s=initial.profiles[2].sources.first()
        assertEquals(34,s.servers.count {it.enabled})
        assertNotNull(s.servers[3].error)
        val after=client.perform(initial,Request(Command.PING,"personal",0,3)).state
        val updated=after.profiles[2].sources.first().servers
        assertNull(updated[3].error)
        assertEquals(s.servers[4],updated[4])
        assertEquals(initial.active.size,after.active.size)
    }
    @Test fun stopAndOfflineCheck() = runBlocking {
        val stopped=client.perform(initial,Request(Command.ROUTING)).state
        assertFalse(stopped.running)
        assertTrue(stopped.active.isEmpty())
        val reply=client.perform(stopped,Request(Command.CHECK,host="example.com"))
        assertNotNull(reply.error)
        assertNull(reply.result)
    }
}
