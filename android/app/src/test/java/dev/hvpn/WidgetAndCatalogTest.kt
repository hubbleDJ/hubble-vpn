package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class WidgetAndCatalogTest {
    private val source=Source("Europe",listOf(Server("A",null)),id="shared",libraryId="shared")
    private val auto=Profile("auto","Видео",0,autoConnect=true,sources=listOf(source.copy(id="a")))
    private val manual=Profile("manual","Дом",0,sources=listOf(source.copy(id="b")))
    private val direct=Profile("general","Общий",0)
    private val snapshot=Snapshot(listOf(auto,manual,direct),library=listOf(source))
    private val remove=CatalogRemoval("shared","Europe",true,listOf("auto","manual"))

    @Test fun recoveryKeepsStopAvailableAndShowsRetryState() {
        val waiting=auto.copy(failed=true,retryStage="Повтор через 4 с")
        val recovering=auto.copy(connected=true,retrying=true,retryStage="Ищем замену…")
        for (profile in listOf(waiting,recovering)) {
            assertEquals(profile.retryStage,profile.status)
            val snapshotWithFailure=snapshot.copy(running=true,profiles=listOf(profile,manual,direct))
            assertEquals(listOf(Request(Command.DISCONNECT,auto.id)),snapshotWithFailure.autoRequests(false))
        }
        assertEquals("Ошибка · блокировка",auto.copy(failed=true).status)
    }

    @Test fun explicitGroupCommandsIgnoreManualAndPreserveRouting() {
        assertEquals(listOf(Request(Command.CONNECT,"auto")),snapshot.autoRequests(true))
        val active=snapshot.copy(running=true,profiles=listOf(auto.copy(connected=true),manual.copy(connected=true),direct))
        assertTrue(active.autoActive)
        assertTrue(active.autoRequests(true).isEmpty())
        assertEquals(listOf(Request(Command.DISCONNECT,"auto")),active.autoRequests(false))
        val after=active.copy(profiles=listOf(auto,manual.copy(connected=true),direct.copy(autoConnect=true,connected=true)))
        assertFalse(after.autoActive)
        assertFalse(after.canStopAutoRouting(true))
        assertFalse(after.copy(profiles=listOf(auto,manual.copy(failed=true),direct)).canStopAutoRouting(true))
        assertFalse(snapshot.copy(running=true).canStopAutoRouting(false))
        assertTrue(snapshot.copy(running=true).canStopAutoRouting(true))
    }

    @Test fun routingStartSelectsOnlyEligibleAutoProfilesWithIndividualHints() {
        val login=source.copy(servers=listOf(Server("Login",null,needsAuth=true)))
        val configured=snapshot.copy(profiles=listOf(
            auto.copy(lastNode="last"), auto.copy(id="other"), manual,
            auto.copy(id="login",sources=listOf(login)),
            auto.copy(id="empty",sources=emptyList()),
            auto.copy(id="disabled",sources=listOf(source.copy(enabled=false))),
            direct.copy(autoConnect=true)))
        assertEquals(mapOf("auto" to "last","other" to ""),configured.routingStarts())
        assertTrue(configured.copy(profiles=listOf(manual,direct)).routingStarts().isEmpty())
    }

    @Test fun doNotConnectEmptyOrInteractiveProfilesAutomatically() {
        val login=source.copy(servers=listOf(Server("Login",null,needsAuth=true)))
        assertTrue(snapshot.copy(profiles=listOf(auto.copy(sources=listOf(login)))).autoRequests(true).isEmpty())
        assertTrue(snapshot.copy(profiles=listOf(auto.copy(sources=emptyList()))).autoRequests(true).isEmpty())
        assertTrue(snapshot.copy(profiles=listOf(auto.copy(retrying=true))).autoActive)
    }

    @Test fun deleteSharedSourceRemovesBindingsArchiveAndResumeHint() {
        val other=source.copy(id="different",libraryId="different")
        val change=remove.applyTo(snapshot.copy(profiles=listOf(auto.copy(lastNode="A",archive=listOf(source)),
            manual.copy(sources=manual.sources+other),direct),library=listOf(source,other)))
        assertNull(change.error)
        assertEquals(listOf(other),change.state.library)
        assertEquals(listOf(other),change.state.vpn.last().sources)
        assertTrue(change.state.vpn.first().sources.isEmpty())
        assertTrue(change.state.vpn.first().archive.isEmpty())
        assertNull(change.state.vpn.first().lastNode)
        assertEquals(3,change.state.profiles.size)
    }

    @Test fun rejectActiveStaleOrReboundSource() {
        for(p in listOf(auto.copy(connected=true),auto.copy(failed=true),auto.copy(retrying=true),auto.copy(sources=emptyList()))) {
            val current=snapshot.copy(profiles=listOf(p,manual,direct))
            assertNotNull(remove.applyTo(current).error)
            assertSame(current,remove.applyTo(current).state)
        }
        assertNotNull(remove.copy(name="old").applyTo(snapshot).error)
    }

    @Test fun deletingLastSetClearsUnusedPrivatePointerButNeverBreaksAssignedRules() {
        val target=CatalogRemoval("r","Сеть",false,emptyList())
        val data=snapshot.copy(sets=listOf(Rules("r","Сеть",0)),profiles=listOf(auto.copy(privateRoute="r"),direct))
        val deleted=target.applyTo(data)
        assertNull(deleted.error)
        assertTrue(deleted.state.sets.isEmpty())
        assertNull(deleted.state.vpn.first().privateRoute)
        val linked=data.copy(profiles=listOf(auto,direct.copy(route="r")))
        assertNotNull(target.applyTo(linked).error)
        assertNotNull(target.copy(profiles=listOf("general")).applyTo(linked).error)
    }
}
