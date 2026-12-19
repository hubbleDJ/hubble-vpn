package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class SourceLibraryTest {
    private val a=Server("Russia",31,id="a",parameters=mapOf("x-durev-block" to "russian"))
    private val b=Server("EU",52,id="b",parameters=mapOf("x-durev-block" to "torrent"))
    private val keep=ServerFilter("x-durev-block","Russian")
    private val omit=ServerFilter("name","rUSsIa",true)
    private val feed=Source("main",listOf(a,b),id="one",refreshable=true)
    private val p=Profile("youtube","YouTube",0,sources=listOf(feed.copy(filters=listOf(keep))))
    private val q=Profile("telegram","Telegram",0)
    private val material=Material("test","https://example.org/subscription")
    @Test fun keysStayInOneSourceAcrossBindings() {
        for((kind,scheme,protocol) in listOf(Triple("vless","vless","VLESS"),Triple("hysteria2","hy2","Hysteria2"))) {
            val user=java.util.UUID.randomUUID()
            val one="$scheme://$user@example.org:443#North"
            val two="$scheme://$user@example.org:8443#South"
            fun parse(m:Material):Source {
                val rows=m.content.lines().distinct().map { key->
                    when(key) {
                        one->a
                        two->b
                        else->throw Problem("Invalid")
                    }.copy(protocol=protocol)
                }
                return Source(rows.first().name,rows)
            }
            val text="$one\r\n\r\n$two\n$one"
            assertEquals(kind,pastedKeyKind(text))
            val (m,source)=parseKeySource(text,kind,false,::parse)
            val snapshot=Snapshot(listOf(q,Vault.general)).withLocalSource(source,"Group",kind,m,emptyMap())
            val group=snapshot.library.single()
            assertEquals(2,group.servers.size)
            assertEquals(protocol,group.libraryType)
            val materials=mutableMapOf(group.id to m)
            val first=q.link(listOf(group))
            val second=q.copy(id="other").link(listOf(group))
            val linked=snapshot.copy(profiles=listOf(first,second,Vault.general)).withLibrary(materials)
            assertEquals(1,linked.library.size)
            for(row in linked.vpn)assertEquals(2,row.sources.single().servers.size)
            val bad="$one\n\n$scheme://bad\n$two"
            val failure=assertThrows(Problem::class.java){parseKeySource(bad,kind,false,::parse)}
            assertTrue(failure.reason.contains("3"))
            assertFalse(failure.reason.contains(user.toString()))
            val (clean,valid)=parseKeySource(bad,kind,true,::parse)
            assertEquals(2,valid.servers.size)
            assertFalse("bad" in clean.content)
            assertThrows(Problem::class.java){parseKeySource("$one$two",kind,true,::parse)}
            assertThrows(Problem::class.java){parseKeySource(("$one\n").repeat(101),kind,true,::parse)}
        }
        assertEquals("",pastedKeyKind("vless://a\nhy2://b"))
    }

    @Test fun createLocalThenShare() {
        for((kind,protocol) in mapOf("vless" to "VLESS","static" to "TROJAN","wireguard" to "WireGuard",
                "ssh" to "SSH","bypass" to "Напрямую","openvpn" to "OpenVPN")) {
            val m=Material("test",format=kind)
            val parsed=Source("test",listOf(a.copy(protocol=protocol)))
            val created=Snapshot(listOf(Vault.general)).withLocalSource(parsed," Local ",kind,m,emptyMap())
            assertTrue(created.vpn.isEmpty())
            val s=created.library.single()
            assertEquals("Local",s.name)
            val inputs=mutableMapOf(s.id to m)
            assertThrows(Problem::class.java){created.withLocalSource(parsed,"Duplicate",kind,m,inputs)}
            val first=q.copy(route="rules").link(listOf(s))
            val second=q.copy(id="second",route="rules").link(listOf(s))
            val linked=created.copy(profiles=listOf(first,second,Vault.general)).withLibrary(inputs)
            assertEquals(1,linked.library.size)
            assertNotEquals(first.sources.single().id,second.sources.single().id)
            for(row in linked.vpn)assertSame(m,inputs[row.sources.single().id])
        }
    }
    @Test fun attachedFileRoutesOncePerProfile(){
        val file=Source("Office",listOf(b.copy(protocol="OpenVPN")),id="office")
        val created=Snapshot(listOf(q,Vault.general),library=listOf(file))
        val proposed=created.copy(profiles=listOf(q.link(listOf(file)),Vault.general))
        val rules=listOf("ip_cidr:192.0.2.0/24")
        val saved=proposed.withAttachedRules(created){rules}
        assertEquals(rules,saved.sets.single()[Action.VIA])
        assertEquals(saved,saved.withAttachedRules(saved){error("should not reimport")})
    }

    @Test fun standaloneMeasurementsAndBinding(){
        val item=feed.copy(libraryId=feed.id,servers=feed.servers.map { it.copy(latency=null) })
        val materials=mutableMapOf(item.id to material)
        val data=Snapshot(listOf(Vault.general),library=listOf(item)).withLibrary(materials)
        assertTrue(data.vpn.isEmpty())
        val saved=data.library.single()
        assertEquals("example.org",saved.host)
        val measured=saved.withMeasurements(mapOf("a" to -1,"b" to 19))
        assertEquals(19,measured.fastest)
        assertNotNull(measured.servers.first().error)
        val retry=measured.withMeasurements(mapOf("a" to 11))
        assertEquals(11,retry.fastest)
        assertNull(retry.servers.first().error)
        assertEquals(19,retry.servers.last().latency)
        val linked=q.link(listOf(retry))
        assertTrue(linked.sources.single().servers.all { it.enabled && it.latency==null && it.error==null })
        val attached=data.copy(profiles=listOf(linked,Vault.general)).withLibrary(materials)
        assertEquals(1,attached.library.size)
        assertSame(material,materials[linked.sources.single().id])
    }

    @Test fun migrateAndShare(){
        val materials=mutableMapOf("one" to material,"two" to material.copy())
        val duplicate=feed.copy(id="two",filters=listOf(omit))
        val data=Snapshot(listOf(p,q.copy(sources=listOf(duplicate)))).withLibrary(materials)
        assertEquals(1,data.library.size)
        assertSame(materials["one"],materials["two"])
        assertEquals(31,data.vpn.first().sources.single().fastest)
        assertEquals(52,data.vpn.last().sources.single().fastest)
        assertEquals(data,data.withLibrary(materials))
        val detached=data.copy(profiles=listOf(q)).withLibrary(materials)
        val linked=q.link(detached.library)
        assertTrue(linked.sources.single().filters.isEmpty())
        assertFalse(linked.canLink(detached.library.single()))
        val next=detached.copy(profiles=listOf(linked)).withLibrary(materials)
        assertSame(material,materials[next.vpn.single().sources.first().id])
        assertEquals(2,next.vpn.single().sources.single().included)
    }
    @Test fun independentBindings(){
        val main=feed.copy(libraryId="first",filters=listOf(keep,omit))
        val reserve=feed.copy(id="reserve",libraryId="second",servers=listOf(a.copy(enabled=false),b))
        assertEquals(0,main.included)
        assertEquals(1,reserve.included)
        assertFalse(keep.accepts(a.copy(parameters=emptyMap())))
        assertFalse(keep.accepts(a.copy(parameters=mapOf("x-durev-block" to "russian-extra"))))
        assertTrue(omit.accepts(b))
        val old=feed.copy(id="archive",libraryId="first")
        val profile=p.copy(sources=listOf(main.copy(servers=emptyList())),archive=listOf(old))
        assertFalse(profile.allowed(old,b,true))
        assertFalse(profile.allowed(old,a,true))
        assertFalse(profile.copy(sources=emptyList()).allowed(old,a,true))
        assertFalse(profile.allowed(old.copy(libraryId=""),a,true))
        assertTrue(profile.copy(sources=listOf(main.copy(filters=listOf(keep),servers=emptyList()))).allowed(old,a,true))
    }
    @Test fun preserveProtocolBoundaries(){
        val file=feed.copy(id="file",servers=listOf(b.copy(protocol="OpenVPN")))
        assertFalse(p.canLink(file))
        assertTrue(q.canLink(file))
        assertFalse(q.link(listOf(file)).canLink(feed))
        assertEquals(2,q.link(listOf(feed,feed.copy(id="other"))).sources.size)
    }
}
