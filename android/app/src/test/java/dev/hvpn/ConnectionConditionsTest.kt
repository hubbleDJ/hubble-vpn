package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class ConnectionConditionsTest {
    private val identity=KnownNetwork("Lab",gateway="192.168.10.1",subnet="192.168.10.0/24",certificate="a".repeat(64))
    private val home=Profile("lan","Дом",0,autoConnect=true,networkFilters=listOf(NetworkFilter(identity,true)),
        sources=listOf(Source("Дом",listOf(Server("Роутер",null,protocol="WireGuard")))))
    private val other=home.copy(id="other",networkFilters=emptyList(),connected=true)
    private val all=Snapshot(listOf(home,other,Profile("general","Общий",0)))
    private val policy=ConnectionConditions()
    private val start=Request(Command.CONNECT,home.id)
    private val stop=Request(Command.DISCONNECT,home.id)

    @Test fun startAtHomeThenSwitchToCellularAndBack() {
        val (initial,actions)=policy.evaluate(all,identity,true)
        assertTrue(initial.routingStarts().isEmpty())
        assertTrue(initial.vpn.first().networkPaused)
        assertTrue(actions.isEmpty())
        assertTrue(policy.evaluate(initial,null).second.isEmpty())
        val (away,connect)=policy.evaluate(initial,KnownNetwork())
        assertEquals(listOf(start),connect)
        assertEquals(mapOf("lan" to ""),away.routingStarts())
        assertTrue(policy.evaluate(away,KnownNetwork()).second.isEmpty())
        val connected=away.copy(profiles=listOf(home.copy(connected=true),other))
        val (back,disconnect)=policy.evaluate(connected,identity)
        assertEquals(listOf(stop),disconnect)
        assertEquals(other,back.vpn.last())
        assertTrue(policy.evaluate(initial,identity).second.isEmpty())
    }

    @Test fun sameAddressesDifferentCertificateAndInverseRule() {
        val inside=home.copy(id="inside",networkFilters=listOf(NetworkFilter(identity)))
        val snapshot=Snapshot(listOf(home,inside,other))
        val (foreign,_)=policy.evaluate(snapshot,identity.copy(certificate="f".repeat(64)),true)
        assertEquals(setOf("lan"),foreign.routingStarts().keys)
        val (local,requests)=policy.evaluate(foreign,identity)
        assertEquals(listOf(Request(Command.CONNECT,"inside")),requests)
        assertEquals(setOf("inside"),local.routingStarts().keys)
        assertTrue(policy.evaluate(local,identity).second.isEmpty())
    }

    @Test fun editingRulesDoesNotStartDisabledProfilesOrReplayPasswords() {
        policy.evaluate(all,identity,true)
        val disabled=all.copy(profiles=listOf(home.copy(autoConnect=false)))
        assertTrue(policy.evaluate(disabled,KnownNetwork()).second.isEmpty())
        val auth=home.copy(sources=listOf(Source("Login",listOf(Server("Login",null,needsAuth=true)))))
        assertTrue(policy.evaluate(Snapshot(listOf(auth)),KnownNetwork()).second.isEmpty())
        policy.clear()
        assertTrue(policy.evaluate(all,KnownNetwork(),true).second.isEmpty())
    }

    @Test fun multipleNetworksAndOverlappingExclusion() {
        val wifi=KnownNetwork("Office",ssid="Office")
        val lan=KnownNetwork("Lab",mac="02:12:34:56:78:90")
        val allow=listOf(NetworkFilter(wifi),NetworkFilter(lan))
        assertTrue(allow.allows(wifi))
        assertTrue(allow.allows(lan))
        assertFalse(allow.allows(KnownNetwork()))
        val both=wifi.copy(mac=lan.mac)
        val filters=allow+NetworkFilter(both,true)
        assertFalse(filters.allows(both))
        assertTrue(filters.allows(wifi))
        val profile=home.copy(networkFilters=filters)
        val state=Snapshot(listOf(profile),knownNetworks=listOf(wifi.copy(name="Existing"))).withNetworks()
        assertEquals(3,state.knownNetworks.size)
        assertEquals("Existing",state.vpn.single().networkFilters.first().network.name)
    }
}
