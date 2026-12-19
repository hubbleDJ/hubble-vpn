package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class LocalRulesTest {
    private val source=Source("Office",listOf(Server("Lab",null,id="node",protocol="OpenVPN")),id="source")
    private val shared=Rules("shared","Team",0,mapOf(Action.BLOCK to listOf("domain:example.org")))
    private val profile=Profile("lab","Office",0,"OpenVPN",sources=listOf(source),route=shared.id)
    private val rules=listOf("ip_cidr:10.20.0.0/16","domain_suffix:demo.invalid")

    @Test fun importAndPushPreserveSharedAndManualEdits() {
        val catalog=Snapshot(listOf(profile),listOf(shared))
        val first=catalog.withLocalRules(profile,rules.take(1))
        val next=first.withLocalRules(first.vpn.single(),rules,"node")
        val vpn=next.vpn.single()
        assertTrue(vpn.sources.single().pushed)
        assertEquals(shared.id,vpn.route)
        assertEquals(shared,next.sets.first())
        assertEquals(rules,next.sets.last()[Action.VIA])
        val manual=next.copy(sets=listOf(shared,next.sets.last().replace(Action.VIA,emptyList())))
        assertSame(manual,manual.withLocalRules(vpn,rules,"node"))
        assertEquals(next,next.selected(setOf(source.id)))
    }
    @Test fun unlinkedPushCreatesOwnedSet() {
        val p=profile.copy(route=null)
        val catalog=Snapshot(listOf(p))
        assertSame(catalog,catalog.withLocalRules(p,rules,"wrong"))
        val next=catalog.withLocalRules(p,rules,"node")
        assertEquals(next.vpn.single().route,next.sets.single().id)
        assertEquals(next.vpn.single().privateRoute,next.sets.single().id)
    }
}
