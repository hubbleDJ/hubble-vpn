package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class WidgetModelTest {
    private val source=Source("Demo",listOf(Server("Local",null)))
    private val profile=Profile("lab","Рабочий",0,sources=listOf(source),autoConnect=true)
    private val direct=Profile("general","Общий",0)
    private fun model(row:Profile,request:Request?=null)=Snapshot(listOf(row,direct)).widgetModel(request)

    @Test fun widgetCanStopItsTunnelWhileWaitingForNetworkChange() {
        val paused=profile.copy(networkPaused=true,networkFilters=listOf(NetworkFilter(KnownNetwork("Lab",ssid="Lab"),true)))
        val state=Snapshot(listOf(paused,direct),running=true)
        assertTrue(state.widgetModel(null,startedByAuto=true).autoActive)
        assertTrue(state.canStopAutoRouting(true))
        assertFalse(state.widgetModel(null,startedByAuto=false).autoActive)
    }

    @Test fun noProfileServerLinksInRemoteViews() {
        val secretLabel="sample://local"
        val row=model(profile.copy(name=secretLabel,connected=true,server=secretLabel,latency=42)).rows.first()
        assertEquals("VPN",row.name)
        assertEquals("VPN",row.detail)
        assertEquals("42 мс",row.latency)
    }

    @Test fun statusAndActionsUseConfirmedSessionOrCurrentCommand() {
        val pending=model(profile,Request(Command.CONNECT,profile.id))
        assertTrue(pending.autoBusy)
        assertTrue(pending.rows.first().busy)
        assertFalse(pending.rows.last().busy)
        assertFalse(model(profile,Request(Command.PING,profile.id)).autoBusy)
        assertTrue(model(profile.copy(failed=true)).autoActive)
        assertTrue(model(profile.copy(sources=emptyList())).rows.first().empty)
        assertFalse(model(profile.copy(sources=emptyList())).autoReady)
    }
}
