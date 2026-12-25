package dev.hvpn

import org.junit.Assert.*
import org.junit.Test

class ValidationTest {
    @Test fun allTrafficPreservesExceptions() {
        val r=Rules("test","Test",0,mapOf(Action.VIA to listOf("domain:example.org","ip_cidr:0.0.0.0/0"),
            Action.IGNORE to listOf("geoip:ru"),Action.BLOCK to listOf("domain:blocked.org")))
        val full=r.withAllTraffic(true)
        assertTrue(full.allTraffic)
        assertEquals(3,full[Action.VIA].size)
        assertEquals(full,full.withAllTraffic(true))
        assertEquals(r.replace(Action.VIA,listOf("domain:example.org")),full.withAllTraffic(false))
        assertTrue(full[Action.VIA].contains(syntax("ip_cidr","::/0")!!))
    }
    @Test fun addressParsing() {
        assertEquals("chatgpt.com",destination(" https://CHATGPT.com:443/path?q=abc "))
        assertEquals("192.0.2.1",destination("192.0.2.1:443"))
        assertEquals("2001:db8::1",destination("[2001:db8::1]:443"))
        assertNull(destination("https://example.com:70000"))
        assertNull(destination("invalid host"))
        assertNull(destination("https://user@example.com"))
    }
    @Test fun routingSyntax() {
        assertEquals("domain_suffix:youtube.com",syntax("domain_suffix","youtube.com/"))
        assertNull(syntax("domain","youtube.com/path"))
        assertNull(syntax("ip_cidr","10.0.0.1/+1"))
        assertNull(syntax("ip_cidr","10.0.0.1/24."))
        assertEquals("domain_suffix:chatgpt.com",syntax("domain_suffix","ChatGPT.com."))
        assertEquals("ip_cidr:2001:db8::/32",syntax("ip_cidr","2001:db8::/32"))
        assertEquals("ip_cidr:192.0.2.1/32",syntax("ip_cidr","192.0.2.1"))
        assertNull(syntax("ip_cidr","172.16.0.0/33"))
        assertNull(syntax("domain","192.0.2.1"))
        assertNull(syntax("domain","a..b"))
        assertNull(syntax("domain","-bad.example"))
    }
    @Test fun accessAndGeo() {
        assertTrue(validSite("https://test.invalid/health"))
        assertFalse(validSite("https://user@test.invalid"))
        assertFalse(validSite("https://test.invalid/health?session=1"))
        assertEquals("geosite:telegram",syntax("geosite","Telegram"))
        assertEquals("geoip:de",syntax("geoip","DE"))
        assertNull(syntax("geosite","../local"))
    }
    @Test fun editingKeepsOriginal() {
        val original=Rules("ai","AI",0,mapOf(Action.VIA to listOf("domain:example.com")))
        val copy=original.replace(Action.IGNORE,listOf("geoip:ru"))
        assertEquals(1,original.count)
        assertEquals(2,copy.count)
        assertEquals(original[Action.VIA],copy[Action.VIA])
    }
}
