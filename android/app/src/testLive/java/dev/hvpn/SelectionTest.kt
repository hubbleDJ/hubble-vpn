package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class SelectionTest {
    private val first=Source("One",emptyList(),id="a")
    private val second=Source("Two",emptyList(),id="b")
    private val personal=Profile("one","Personal",0,route="r",sources=listOf(first,second))
    private val rule=Rules("r","Rules",0,mapOf(Action.VIA to listOf("domain:example.org")))
    private val general=Profile("general","Общий",0,route="block")
    private val block=Rules("block","Общий",0,mapOf(Action.BLOCK to listOf("domain:example.net")))
    private val sample=Snapshot(listOf(personal,general),listOf(rule,block),stored=listOf(Stored("opaque","Work","openvpn")))

    @Test fun sourceTransferIsIndependentAndDeduplicated() {
        val saved=second.copy(id="src-free",libraryId="src-free")
        val shared=first.copy(id="src-main",libraryId="src-main")
        val p=personal.copy(sources=listOf(first.copy(libraryId=shared.id,enabled=false)))
        val data=sample.copy(profiles=listOf(p,general),library=listOf(saved,shared))
        val sources=data.selected(setOf(saved.id))
        assertEquals(setOf(saved.id),sources.items())
        assertEquals(listOf(saved),sources.library)
        assertTrue(sources.profiles.isEmpty() && sources.sets.isEmpty() && sources.stored.isEmpty())
        assertEquals(listOf(shared),data.selected(setOf(first.id)).library)
        assertEquals(listOf(shared),data.selected(setOf(shared.id)).library)
        assertTrue(data.selected(setOf(shared.id)).profiles.isEmpty())
        val local=Snapshot(listOf(general),library=listOf(saved))
        val duplicate=saved.copy(id="src-import",libraryId="src-import")
        val material=Material(java.util.UUID.randomUUID().toString())
        val materials=mapOf(saved.id to material,duplicate.id to material,shared.id to Material("different"))
        val chosen=sources.copy(library=listOf(duplicate,shared)).newSources(local,materials)
        val merged=local.merged(chosen)
        assertEquals(listOf(saved,shared),merged.library)
        assertEquals(local.profiles,merged.profiles)
    }

    @Test fun onlySelectedSourceAndDependencies() {
        val subset=sample.selected(setOf("a"))
        assertEquals(listOf(personal.copy(sources=listOf(first))),subset.profiles)
        assertEquals(listOf(rule),subset.sets)
        assertTrue(subset.stored.isEmpty())
        assertTrue(sample.selected(setOf("r")).profiles.isEmpty())
        assertEquals(listOf(block),sample.selected(setOf("general")).sets)
        assertEquals(sample,sample.selected(sample.items()))
        assertTrue(sample.selected(emptySet()).items().isEmpty())
    }

    @Test fun geodataAndSettingsAreIndependentOfRouteDependencies() {
        val names=mapOf("geoip:ru" to "Офис","geosite:telegram" to "Мессенджер")
        val data=sample.copy(sets=listOf(rule.replace(Action.VIA,listOf("geoip:ru")),block),
            geoNames=names,databases=true,network=NetworkSettings())
        assertEquals(data,data.selected(data.items()))
        val subset=data.selected(setOf(first.id))
        assertEquals(mapOf("geoip:ru" to "Офис"),subset.geoNames)
        assertFalse(subset.databases)
        assertNull(subset.network)
        val db=data.selected(setOf(DATABASES_ID))
        assertTrue(db.databases)
        assertTrue(db.geoNames.isEmpty() && db.profiles.isEmpty() && db.sets.isEmpty())
        val local=sample.copy(geoNames=mapOf("geoip:ru" to "Локальное название"))
        val merged=local.merged(data.selected(names.keys+DATABASES_ID))
        assertEquals("Локальное название",merged.geoNames["geoip:ru"])
        assertEquals("Мессенджер",merged.geoNames["geosite:telegram"])
        assertTrue(merged.databases)
    }

    @Test fun exportCopyWithoutOriginal() {
        val copy=sample.duplicateProfile("one","copy","New").next
        val clone=copy.vpn.last()
        val selected=copy.selected(clone.sources.map { it.id }.toSet())
        assertEquals(listOf(clone),selected.vpn)
        assertEquals(clone.route,selected.sets.single().id)
        assertNotEquals(rule.id,clone.route)
        assertTrue(selected.items().intersect(sample.items()).isEmpty())
    }

    @Test fun mergeDoesNotReplaceProfilesOrWeakenGeneralRules() {
        val local=Rules("local","Общий",0,mapOf(Action.BLOCK to listOf("domain:example.com")))
        val existing=Snapshot(listOf(personal.copy(id="old",route=null,sources=emptyList(),connected=true),
            general.copy(route=local.id)),listOf(local),running=true)
        val updated=existing.merged(sample)
        assertTrue(updated.running)
        assertEquals(existing.vpn.first(),updated.vpn.first())
        assertEquals("Personal · копия 1",updated.vpn.last().name)
        assertEquals(rule.id,updated.vpn.last().route)
        assertEquals("general",updated.profiles.last().id)
        assertEquals(local,updated.sets.first())
        val combined=updated.sets.single { it.id==updated.profiles.last().route }
        assertEquals(local[Action.BLOCK]+block[Action.BLOCK],combined[Action.BLOCK])
        assertEquals(sample.stored,updated.stored)
    }
}
