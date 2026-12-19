package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class SiteTest {
    @Test fun policyRoundTrip(){
        val url="https://example.org/"
        assertEquals(url, Site.read(url).encode())
        for(mode in listOf("preferred","diagnostic","required")){
            val entry=Site(url,"example",mode)
            assertEquals(entry,Site.read(entry.encode()))
        }
    }
    @Test fun updateOnlyReviewedRules(){
        val one=Profile("one","One",0,route="shared")
        val two=Profile("two","Two",0,route="shared")
        val rules=Rules("shared","Shared",0,mapOf(Action.BLOCK to listOf("domain:deny.example"),Action.VIA to listOf("domain:site.example")))
        val base=Snapshot(profiles=listOf(one,two),sets=listOf(rules))
        val after=base.addCheckedRoutes(one,listOf("cdn.example","site.example"))!!
        assertEquals(base.profiles,after.profiles)
        assertEquals(rules[Action.BLOCK],after.sets.single()[Action.BLOCK])
        assertEquals(listOf("domain:site.example","domain:cdn.example"),after.sets.single()[Action.VIA])
        assertNull(base.addCheckedRoutes(one,listOf("https://bad.example/path")))
        assertNull(base.addCheckedRoutes(one.copy(id="general"),listOf("cdn.example")))
        val own=one.copy(route=null)
        val private=base.copy(profiles=listOf(own,two)).addCheckedRoutes(own,listOf("cdn.example"))!!
        assertEquals(2,private.sets.size)
        assertEquals(private.profiles.first().privateRoute,private.sets.last().id)
        assertEquals(rules,private.sets.first())
        assertEquals(two,private.profiles.last())
    }
}
