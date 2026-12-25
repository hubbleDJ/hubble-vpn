package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class NetworkChangesTest {
    @Test fun resumeAfterSleepAndIgnoreLossOfPreviousNetwork() {
        val link=NetworkChanges("wifi")
        assertEquals(NetworkEvent.DNS,link.properties("wifi"))
        assertEquals(NetworkEvent.LOST,link.lost("wifi"))
        assertNull(link.lost("wifi"))
        assertEquals(NetworkEvent.RESTORED,link.properties("wifi"))
        assertEquals(NetworkEvent.RESTORED,link.properties("ethernet"))
        assertNull(link.lost("wifi"))
        assertEquals(NetworkEvent.DNS,link.properties("ethernet"))
        assertNull(link.validation("ethernet",true))
        assertNull(link.validation("ethernet",false))
        assertEquals(NetworkEvent.RESTORED,link.validation("ethernet",true))
        assertNull(link.validation("ethernet",true))
    }

    @Test fun noManualStopOrLoginOverride() {
        fun profile(protocol:String)=Profile("one","Home",0,sources=listOf(
            Source("test",listOf(Server("node",null,protocol=protocol)))))
        val wg=profile("WireGuard")
        assertFalse(wg.resumeOnNetwork())
        assertTrue(wg.copy(connected=true).resumeOnNetwork())
        assertTrue(wg.copy(failed=true).resumeOnNetwork())
        assertFalse(profile("OpenVPN").copy(failed=true,otp=true).resumeOnNetwork())
        assertFalse(profile("VLESS").copy(failed=true).resumeOnNetwork())
        assertFalse(profile("SSH").copy(connected=true).resumeOnNetwork())
    }
}
