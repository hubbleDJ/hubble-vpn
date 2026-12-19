package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class ImportResolutionTest {
    private val feed=Source("Feed",listOf(Server("A",null,id="a")),id="src",libraryId="src",refreshable=true)
    private val binding=feed.copy(id="binding",servers=feed.servers.map { it.copy(enabled=false,priority=4) },
        filters=listOf(ServerFilter("name","test",true)))
    private val localRule=Rules("rule","Common",0,mapOf(Action.VIA to listOf("example.net")))
    private val person=Profile("one","Personal",0,route="rule",sources=listOf(binding))
    private val other=person.copy(id="two",name="Other",sources=listOf(binding.copy(id="binding2")))
    private val local=Snapshot(listOf(person,other,Vault.general),listOf(localRule),library=listOf(feed))
    private val source=feed.copy(id="new",libraryId="new",servers=listOf(Server("New",null,id="a"),Server("B",null,id="b")))
    private val profile=person.copy(id="three",sources=listOf(source.copy(id="newbinding")),route="incoming",checks=listOf("https://example.org"))
    private val updated=Rules("incoming","Common",0,mapOf(Action.BLOCK to listOf("geoip:ru")))
    private val data=Snapshot(listOf(profile,Vault.general),listOf(updated),library=listOf(source),geoNames=mapOf("geoip:ru" to "Country"))
    private val old=Material("first",subscription="https://example.org/first")
    private val next=Material("second",subscription="https://example.org/second")
    private val secrets=listOf("src","binding","binding2").associateWith {old}
    private val materials=listOf("new","newbinding").associateWith {next}
    private val matches=local.matchesFor(data,secrets,materials)
    private val skip=matches.mapValues { ImportAction.SKIP }

    @Test fun archiveOnlyProfileCanBeSelectedAndSkipped() {
        val p=profile.copy(sources=emptyList(),archive=profile.sources)
        val snapshot=Snapshot(profiles=listOf(p))
        assertEquals(p.importIds(),snapshot.importRoots())
        assertEquals(p,snapshot.selected(p.importIds()).vpn.single())
        assertTrue(snapshot.pickImport(p.importIds(),skip).empty)
    }

    @Test fun skippedProfileDoesNotPullDependencies() {
        assertEquals(setOf("newbinding"),data.importRoots())
        assertTrue(data.pickImport(data.importRoots(),skip).empty)
        assertTrue(data.pickImport(setOf("new"),skip).empty)
        assertEquals(2,matches["new"]?.users)
    }

    @Test fun replaceProfileUsesLocalSourceAndRules() {
        val pick=data.pickImport(data.importRoots(),skip+("three" to ImportAction.REPLACE))
        val (result,privateData)=local.resolveImport(pick,matches,secrets,materials)
        assertEquals(listOf("one","two","general"),result.profiles.map { it.id })
        val p=result.vpn.first()
        assertEquals(profile.checks,p.checks)
        assertEquals("rule",p.route)
        assertEquals(local.sets,result.sets)
        assertEquals(local.library,result.library)
        assertTrue(result.geoNames.isEmpty())
        assertEquals("src",p.sources.single().libraryId)
        assertEquals("A",p.sources.single().servers.single().name)
        assertSame(old,privateData["newbinding"])
        assertEquals(other,result.vpn.last())
    }

    @Test fun replaceOnlySourceRebindsEveryUserAndPreservesPolicy() {
        val pick=data.pickImport(setOf("new"),skip+("new" to ImportAction.REPLACE))
        val (result,kept)=local.resolveImport(pick,matches,secrets,materials)
        assertEquals("src",result.library.single().id)
        assertEquals(local.sets,result.sets)
        assertEquals(local.vpn.size,result.vpn.size)
        for(p in result.vpn) {
            val s=p.sources.single()
            assertEquals(binding.filters,s.filters)
            assertFalse(s.servers.first().enabled)
            assertEquals(4,s.servers.first().priority)
            assertEquals("B",s.servers.last().name)
            assertSame(next,kept[s.id])
        }
    }

    @Test fun copyWithIdenticalMaterialSurvivesRebuildingLibrary() {
        val identical=materials.mapValues { old }
        val pick=data.pickImport(data.importRoots(),matches.mapValues { ImportAction.COPY })
        val (result,kept)=local.resolveImport(pick,matches,secrets,identical)
        val restored=result.withLibrary(kept.toMutableMap())
        assertEquals(2,restored.library.size)
        assertEquals(3,restored.vpn.size)
        assertEquals("src",restored.vpn.first().sources.single().libraryId)
        assertEquals("new",restored.vpn.last().sources.single().libraryId)
        assertTrue(restored.library.last().name.contains("копия"))
        assertTrue(restored.vpn.last().name.contains("копия"))
        assertEquals("incoming",restored.vpn.last().route)
    }

    @Test fun replaceRuleKeepsLinksAndPullsGeo() {
        val pick=data.pickImport(setOf("incoming"),skip+("incoming" to ImportAction.REPLACE))
        val (result,_)=local.resolveImport(pick,matches,secrets,materials)
        assertEquals(updated.copy(id="rule"),result.sets.single())
        assertEquals(data.geoNames,result.geoNames)
        assertEquals(local.profiles,result.profiles)
    }
}
