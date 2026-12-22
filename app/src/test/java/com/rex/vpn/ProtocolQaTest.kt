package com.rex.vpn

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

/**
 * Non-SSH protocols: link parse -> serialize -> re-parse round-trips, Xray outbound
 * structure, and malformed-input handling. Node parsing is hand-rolled (no
 * android.net.Uri / android.util.Base64), so all of this runs on the JVM.
 * Outbound shapes were also validated against a real Xray 26.11.9 `run -test`.
 */
class ProtocolQaTest {

    private val uuid = "123e4567-e89b-12d3-a456-426614174000"

    private fun fields(n: Node) = listOf(
        n.type, n.name, n.addr, n.port.toString(), n.id, n.method, n.flow, n.net, n.path, n.host,
        n.mode, n.sec, n.sni, n.fp, n.alpn, n.pbk, n.sid, n.spx, n.pcs, n.insecure.toString(),
        n.obfs, n.hop, n.wgIp, n.psk, n.mtu.toString(), n.ns, n.res, n.dnsMode, n.rtype,
        n.qlen.toString(), n.rps.toString(), n.keep.toString(), n.cc, n.authMode.toString(),
        n.gso.toString(), n.fast.toString(), n.venc, n.extra, n.par.toString(),
        n.headerType, n.seed, n.plugin, n.reserved, n.wgKeep.toString()
    )

    /** Parse, serialize, re-parse: every field must survive. Returns the first parse. */
    private fun roundTrip(link: String): Node {
        val n = Node.parse(link)
        assertNotNull("parse failed: $link", n)
        val link2 = n!!.toLink()
        val m = Node.parse(link2)
        assertNotNull("re-parse failed: $link2 (from $link)", m)
        assertEquals("round-trip fields for $link -> $link2", fields(n), fields(m!!))
        return n
    }

    private fun ob(n: Node, mux: Boolean = false, frag: Boolean = false, local: Int = 0): JSONObject =
        n.outbound(mux, frag, local)

    // ---------------------------------------------------------------- VLESS

    @Test fun vlessRealityVision() {
        val n = roundTrip("vless://$uuid@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality" +
            "&sni=www.microsoft.com&fp=chrome&pbk=jCVzF-0jhdCtgVwe6M07HWP2wLDfbpNN4WJkIygRCg8&sid=abcd&spx=%2F&type=tcp#R%20One")
        val o = ob(n)
        assertEquals("vless", o.getString("protocol"))
        assertEquals("xtls-rprx-vision", o.getJSONObject("settings").getString("flow"))
        val st = o.getJSONObject("streamSettings")
        assertEquals("raw", st.getString("network"))
        assertEquals("reality", st.getString("security"))
        assertEquals("www.microsoft.com", st.getJSONObject("realitySettings").getString("serverName"))
        assertFalse(n.plain)
    }

    @Test fun vlessWsTlsFreeHostSni() {
        // Host and SNI are free-form: any domain, kept exactly as written.
        val n = roundTrip("vless://$uuid@cdn.example.com:443?security=tls&sni=free.sni.other-domain.example&fp=firefox" +
            "&alpn=h2,http/1.1&type=ws&host=free.host.other.example&path=%2Fws%3Fed%3D2048#WS")
        val st = ob(n, mux = true).getJSONObject("streamSettings")
        assertEquals("free.host.other.example", st.getJSONObject("wsSettings").getString("host"))
        assertEquals("/ws?ed=2048", st.getJSONObject("wsSettings").getString("path"))
        assertEquals("free.sni.other-domain.example", st.getJSONObject("tlsSettings").getString("serverName"))
        assertEquals("h2", st.getJSONObject("tlsSettings").getJSONArray("alpn").getString(0))
        assertTrue(ob(n, mux = true).has("mux"))
    }

    @Test fun vlessGrpcAuthorityAndMulti() {
        val n = roundTrip("vless://$uuid@example.com:443?security=tls&type=grpc&serviceName=svc&host=grpc.host.example&mode=multi&sni=sni.example#GRPC")
        val g = ob(n).getJSONObject("streamSettings").getJSONObject("grpcSettings")
        assertEquals("svc", g.getString("serviceName"))
        assertEquals("grpc.host.example", g.getString("authority"))
        assertTrue(g.getBoolean("multiMode"))
    }

    @Test fun vlessXhttpExtraAndHttpUpgrade() {
        val n = roundTrip("vless://$uuid@example.com:443?security=tls&type=xhttp&path=%2Fx&host=h.example&mode=packet-up" +
            "&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A16%7D%7D#XH")
        val x = ob(n, mux = true).getJSONObject("streamSettings").getJSONObject("xhttpSettings")
        assertEquals("packet-up", x.getString("mode"))
        assertEquals(16, x.getJSONObject("extra").getJSONObject("xmux").getInt("maxConcurrency"))
        assertFalse("no mux over xhttp", ob(n, mux = true).has("mux"))
        roundTrip("vless://$uuid@example.com:80?security=none&type=httpupgrade&path=%2Fhu&host=h.example#HU")
    }

    @Test fun vlessSplithttpAndH2BecomeXhttp() {
        // Xray 26 removed the http/h2 transport and renamed splithttp: both must land on xhttp with settings.
        val sh = roundTrip("vless://$uuid@example.com:443?security=tls&type=splithttp&path=%2Fx&host=h.example#SH")
        assertEquals("xhttp", sh.net)
        assertEquals("/x", ob(sh).getJSONObject("streamSettings").getJSONObject("xhttpSettings").getString("path"))
        val h2 = Node.parse("vless://$uuid@example.com:443?security=tls&type=http&path=%2Fh2&host=h.example#H2")!!
        assertEquals("xhttp", h2.net)
        assertEquals("stream-one", ob(h2).getJSONObject("streamSettings").getJSONObject("xhttpSettings").getString("mode"))
    }

    @Test fun vlessEncryptionAndPlain() {
        val enc = "mlkem768x25519plus.native.0rtt.GliJat2qR_SzsS2KwxB-K8-xgrqIBtmUIleWmI1NOBI"
        val n = roundTrip("vless://$uuid@example.com:443?encryption=$enc&security=none&type=tcp#Enc")
        assertEquals(enc, ob(n).getJSONObject("settings").getString("encryption"))
        assertFalse("VLESS Encryption is not plain", n.plain)
        val plain = roundTrip("vless://$uuid@example.com:80?security=none&type=ws&path=%2Fws#Plain")
        assertTrue(plain.plain)
        val local = plain.viaLocal(18080)
        assertEquals("127.0.0.1", local.addr)
        assertEquals(18080, local.port)
        assertEquals("example.com", local.host)   // Host header keeps the real name through the forwarder
    }

    @Test fun vlessHeaderTypeAndKcpSeed() {
        val n = roundTrip("vless://$uuid@example.com:80?security=none&type=tcp&headerType=http&host=h.example&path=%2Fp#HT")
        val h = ob(n).getJSONObject("streamSettings").getJSONObject("rawSettings").getJSONObject("header")
        assertEquals("http", h.getString("type"))
        assertEquals("h.example", h.getJSONObject("request").getJSONObject("headers").getJSONArray("Host").getString(0))
        val k = roundTrip("vless://$uuid@example.com:1234?security=none&type=kcp&headerType=wechat-video&seed=seedpw#KCP")
        val ks = ob(k).getJSONObject("streamSettings").getJSONObject("kcpSettings")
        assertEquals("seedpw", ks.getString("seed"))
        assertEquals("wechat-video", ks.getJSONObject("header").getString("type"))
    }

    @Test fun vlessNormalizationAndValidation() {
        val up = Node.parse("VLESS://$uuid@example.com:443?security=TLS&type=TCP#Up")!!
        assertEquals("tls", up.sec); assertEquals("tcp", up.net)
        val ai = roundTrip("vless://$uuid@example.com:443?security=tls&allowInsecure=true&pcs=AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA#AI")
        assertTrue(ai.insecure); assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ai.pcs)
        assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ob(ai).getJSONObject("streamSettings").getJSONObject("tlsSettings").getString("pinnedPeerCertSha256"))
        assertNull(Node.parse("vless://$uuid@example.com:99999?security=tls#BadPort"))
        assertNull(Node.parse("vless://$uuid@example.com:0?security=tls#ZeroPort"))
        assertNull(Node.parse("vless://@example.com:443?security=tls#NoId"))
        assertNull(Node.parse("vless://$uuid@:443?security=tls#NoHost"))
        val v6 = roundTrip("vless://$uuid@[2001:db8::1]:8443?security=tls&type=ws&path=%2F#V6")
        assertEquals("2001:db8::1", v6.addr)
    }

    // ---------------------------------------------------------------- VMess / Trojan

    private fun vmessLink(json: String) = "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray())

    @Test fun vmessVariants() {
        val ws = roundTrip(vmessLink("""{"v":"2","ps":"VM WS","add":"example.com","port":"443","id":"$uuid","aid":"0","scy":"auto","net":"ws","type":"none","host":"h.example","path":"/vm","tls":"tls","sni":"s.example","alpn":"h2","fp":"chrome"}"""))
        assertEquals("vmess", ob(ws).getString("protocol"))
        assertEquals("auto", ob(ws).getJSONObject("settings").getString("security"))
        // numeric port/aid, grpc service name in path, authority in host
        val grpc = roundTrip(vmessLink("""{"v":"2","ps":"VM GRPC","add":"example.com","port":443,"id":"$uuid","aid":0,"scy":"aes-128-gcm","net":"grpc","type":"none","host":"auth.example","path":"svc","tls":"tls"}"""))
        assertEquals("auth.example", ob(grpc).getJSONObject("streamSettings").getJSONObject("grpcSettings").getString("authority"))
        // h2 transport -> xhttp stream-one (Xray 26 removed http transport)
        val h2 = Node.parse(vmessLink("""{"v":"2","ps":"H2","add":"example.com","port":"443","id":"$uuid","net":"h2","host":"h.example","path":"/h2","tls":"tls"}"""))!!
        assertEquals("xhttp", h2.net); assertEquals("stream-one", h2.mode)
        // tcp header camouflage in "type"
        val ht = roundTrip(vmessLink("""{"v":"2","ps":"HT","add":"example.com","port":"80","id":"$uuid","net":"tcp","type":"http","host":"h.example","path":"/p"}"""))
        assertEquals("http", ht.headerType)
        // name in the fragment, empty ps
        val frag = Node.parse(vmessLink("""{"v":"2","ps":"","add":"example.com","port":"443","id":"$uuid","net":"tcp"}""") + "#FragName")!!
        assertEquals("FragName", frag.name)
        assertNull(Node.parse(vmessLink("{}")))
        assertNull(Node.parse("vmess://!!!not-base64!!!"))
    }

    @Test fun trojanVariants() {
        val n = roundTrip("trojan://p%40ss%3Aw%2Brd%23@example.com:443?security=tls&sni=s.example&type=ws&host=h.example&path=%2Ft#Tr")
        assertEquals("p@ss:w+rd#", n.id)
        assertEquals("p@ss:w+rd#", ob(n).getJSONObject("settings").getString("password"))
        // a literal '+' in the password is a plus, not a space
        assertEquals("pa+ss", Node.parse("trojan://pa+ss@example.com:443#TrPlus")!!.id)
        // no security param: trojan defaults to TLS
        val def = roundTrip("trojan://secret@example.com:443#TrDef")
        assertEquals("tls", def.sec); assertFalse(def.plain)
        val plain = roundTrip("trojan://secret@example.com:80?security=none#TrPlain")
        assertTrue(plain.plain)
    }

    // ---------------------------------------------------------------- Shadowsocks

    @Test fun shadowsocksVariants() {
        fun b64u(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())
        val sip = roundTrip("ss://${b64u("aes-256-gcm:secret")}@example.com:8388#SS")
        assertEquals("shadowsocks", ob(sip).getString("protocol"))
        assertEquals("aes-256-gcm", ob(sip).getJSONObject("settings").getString("method"))
        roundTrip("ss://aes-256-gcm:p%40ss%3Aw@example.com:8388#SS2")
        roundTrip("ss://${b64u("2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==")}@example.com:8388#SS2022")
        // legacy whole-link base64 (standard alphabet, may contain '/')
        val legacy = "ss://" + Base64.getEncoder().encodeToString("chacha20-ietf-poly1305:secret@example.com:8388".toByteArray()) + "#Legacy"
        assertEquals("secret", roundTrip(legacy).id)
        // SIP003 plugin is preserved for sharing even though Xray cannot run it
        val plugin = roundTrip("ss://${b64u("aes-256-gcm:secret")}@example.com:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dh.example#SSP")
        assertEquals("obfs-local;obfs=http;obfs-host=h.example", plugin.plugin)
        // ss over ws+tls (Xray transport params)
        val ws = roundTrip("ss://${b64u("aes-256-gcm:secret")}@example.com:443?type=ws&host=h.example&path=%2Fss&security=tls&sni=s.example#SSWS")
        assertEquals("ws", ob(ws).getJSONObject("streamSettings").getString("network"))
        assertEquals("tls", ob(ws).getJSONObject("streamSettings").getString("security"))
        val v6 = roundTrip("ss://${b64u("aes-256-gcm:secret")}@[2001:db8::5]:8388#SS6")
        assertEquals("2001:db8::5", v6.addr)
        assertNull(Node.parse("ss://${b64u("aes-256-gcm:secret")}@example.com:99999#Bad"))
        assertNull(Node.parse("ss://"))
    }

    // ---------------------------------------------------------------- SOCKS5 / HTTP proxy

    @Test fun socksAndHttpProxy() {
        fun b64u(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())
        val socks = roundTrip("socks://${b64u("user:pass")}@example.com:1080#Socks")
        assertEquals("socks", ob(socks).getString("protocol"))
        assertEquals("user", ob(socks).getJSONObject("settings").getString("user"))
        assertEquals("pass", ob(socks).getJSONObject("settings").getString("pass"))
        assertTrue(socks.plain)
        val colon = roundTrip("socks5://user:p:a:ss@example.com:1080#Socks5")
        assertEquals("p:a:ss", ob(colon).getJSONObject("settings").getString("pass"))
        roundTrip("socks5h://user:pass@example.com:1080#Socks5h")
        // username alone must round-trip as itself, not as its base64
        val userOnly = Node().also { it.type = "socks"; it.addr = "example.com"; it.port = 1080; it.id = "alice"; it.name = "U" }
        assertEquals("alice", Node.parse(userOnly.toLink())!!.id)
        // TLS + insecure + pin survive (the pin fetch needs them)
        val tls = roundTrip("socks5://user:pass@example.com:1080?security=tls&sni=s.example&allowInsecure=1&pcs=AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA#SocksTLS")
        assertTrue(tls.insecure); assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", tls.pcs); assertFalse(tls.plain)
        assertEquals("tls", ob(tls).getJSONObject("streamSettings").getString("security"))
        val http = roundTrip("http://user:p%40ss@example.com:8080#HTTP")
        assertEquals("http", ob(http).getString("protocol"))
        val https = Node.parse("https://user:pass@example.com:8443#HTTPSproxy")!!
        assertEquals("http", https.type); assertEquals("tls", https.sec)
        roundTrip(https.toLink())
        // a web/subscription link is not a proxy
        assertNull(Node.parse("http://example.com/sub/path#Web"))
        assertNull(Node.parse("https://example.com/sub?token=x#Sub"))
        assertNull(Node.parse("socks5://user:pass@example.com#NoPort"))
    }

    // ---------------------------------------------------------------- Hysteria2

    @Test fun hysteria2Variants() {
        val n = roundTrip("hysteria2://user:pass@example.com:443/?sni=s.example&insecure=1&obfs=salamander&obfs-password=obfspw#HY2")
        assertEquals("tls", n.sec)   // so the self-signed pin fetch runs for insecure links
        assertTrue(n.insecure)
        val o = ob(n)
        assertEquals("hysteria", o.getString("protocol"))
        assertEquals("user:pass", o.getJSONObject("streamSettings").getJSONObject("hysteriaSettings").getString("auth"))
        val masks = o.getJSONObject("streamSettings").getJSONObject("finalmask").getJSONArray("udp")
        assertEquals("salamander", masks.getJSONObject(0).getString("type"))
        assertEquals("obfspw", masks.getJSONObject(0).getJSONObject("settings").getString("password"))
        val hop = roundTrip("hysteria2://pass@example.com:443,20000-30000/?sni=s.example#Hop")
        assertEquals(443, hop.port); assertEquals("20000-30000", hop.hop)
        val hopMasks = ob(hop).getJSONObject("streamSettings").getJSONObject("finalmask").getJSONArray("udp")
        assertEquals("udphop", hopMasks.getJSONObject(0).getString("type"))
        assertEquals("20000-30000", hopMasks.getJSONObject(0).getJSONObject("settings").getString("remotePorts"))
        val rangeOnly = roundTrip("hysteria2://pass@example.com:20000-30000/?sni=s.example#Hop2")
        assertEquals(20000, rangeOnly.port); assertEquals("20000-30000", rangeOnly.hop)
        // v2rayNG ?mport= form
        assertEquals("20000-30000", roundTrip("hysteria2://pass@example.com:443?mport=20000-30000&sni=s.example#MPort").hop)
        val pin = roundTrip("hy2://pass@example.com:443?insecure=true&pinSHA256=AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA:AA#Pin")
        assertTrue(pin.insecure); assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", pin.pcs)
        val v6 = roundTrip("hysteria2://pass@[2001:db8::2]:443,20000-20100/?sni=s.example#HY6")
        assertEquals("2001:db8::2", v6.addr); assertEquals("20000-20100", v6.hop)
        // auth in the query
        assertEquals("secret", roundTrip("hysteria2://example.com:443/?auth=secret&sni=s.example#AuthQ").id)
        assertNull(Node.parse("hysteria2://pass@example.com:99999#Bad"))
        assertNull(Node.parse("hysteria2://@example.com:443#NoAuth"))
    }

    // ---------------------------------------------------------------- WireGuard

    @Test fun wireguardLinkAndConf() {
        val priv = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        val pub = "ICEiIyQkJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="
        fun enc(s: String) = java.net.URLEncoder.encode(s, "UTF-8")
        val n = roundTrip("wireguard://${enc(priv)}@example.com:51820?publickey=${enc(pub)}" +
            "&address=10.66.0.2/32,fd00::2/128&presharedkey=${enc(pub)}&mtu=1280&reserved=1,2,3&keepalive=25#WG")
        val st = ob(n).getJSONObject("settings")
        assertEquals(priv, st.getString("secretKey"))
        assertEquals(1280, st.getInt("mtu"))
        assertEquals(3, st.getJSONArray("reserved").length())
        val peer = st.getJSONArray("peers").getJSONObject(0)
        assertEquals("example.com:51820", peer.getString("endpoint"))
        assertEquals(25, peer.getInt("keepAlive"))
        // unencoded base64 key with '+' and '/' in the userinfo
        val plus = Node.parse("wireguard://ab+cd/ef=@example.com:51820?publickey=$pub&address=10.0.0.2#WGPlus")!!
        assertEquals("ab+cd/ef=", plus.id)
        roundTrip(plus.toLink())
        // IPv6 endpoint + IPv6 tunnel address without prefix gets /128, not /32
        val v6 = roundTrip("wireguard://${enc(priv)}@[2001:db8::3]:51820?publickey=${enc(pub)}&address=fd00::2#WG6")
        assertEquals("fd00::2/128", ob(v6).getJSONObject("settings").getJSONArray("address").getString(0))
        assertEquals("[2001:db8::3]:51820", ob(v6).getJSONObject("settings").getJSONArray("peers").getJSONObject(0).getString("endpoint"))
        // empty address / silly MTU still produce a usable outbound
        val bare = Node().also { it.type = "wg"; it.addr = "example.com"; it.port = 51820; it.id = priv; it.pbk = pub; it.mtu = 0 }
        assertEquals("10.0.0.2/32", ob(bare).getJSONObject("settings").getJSONArray("address").getString(0))
        assertEquals(1420, ob(bare).getJSONObject("settings").getInt("mtu"))
        // .conf file: first peer only, keepalive, reserved, inline comments
        val conf = """
            [Interface]
            PrivateKey = $priv
            Address = 10.66.0.2/32, fd00::2/128
            DNS = 1.1.1.1
            MTU = 1280
            Reserved = 1, 2, 3
            [Peer]
            PublicKey = $pub
            PresharedKey = $pub
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = example.com:51820 # main
            PersistentKeepalive = 25
            [Peer]
            PublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Endpoint = other.example:51820
        """.trimIndent()
        val c = Node.wgConf(conf)!!
        assertEquals("example.com", c.addr); assertEquals(pub, c.pbk); assertEquals(25, c.wgKeep)
        assertEquals("1,2,3", c.reserved); assertEquals(1280, c.mtu)
        roundTrip(c.toLink())
        assertNull(Node.wgConf("[Interface]\nPrivateKey = $priv\n"))
        assertNull(Node.parse("wireguard://${enc(priv)}@example.com:51820?address=10.0.0.2#NoPub"))
    }

    // ---------------------------------------------------------------- UDP Custom

    @Test fun udpCustomLines() {
        val panel = roundTrip("udpcustom://example.com:1-65535@user:pass#UDP")
        assertEquals(36712, panel.port)   // a range means any port; the server listens on 36712
        assertEquals("user:pass", panel.id)
        val bare = Node.parse("example.com:36712@user:p:a:ss")!!
        assertEquals("p:a:ss", bare.id.substringAfter(':'))
        // swapped old form with a dotted username is still user:pass@host:port
        val swapped = Node.parse("user.name:pass@example.com:36712")!!
        assertEquals("example.com", swapped.addr); assertEquals("user.name:pass", swapped.id)
        val v6 = Node.parse("[2001:db8::4]:36712@user:pass")!!
        assertEquals("2001:db8::4", v6.addr)
        roundTrip(v6.toLink())
        assertNull(Node.parse("[abc@user:pass"))            // malformed bracket: null, not a crash
        assertTrue(Node.parseMany("[abc@user:pass").isEmpty())
        assertNull(Node.parse("example.com:99999@user:pass"))
        assertNull(Node.parse("example.com:36712@user:"))
        // engine config generation (pure part of UdpCustom)
        val cfg = UdpCustom.configJson(panel, "203.0.113.7", 10808, 0, -5, true)
        assertEquals("203.0.113.7:36712", cfg.getString("server"))
        assertEquals("user:pass", cfg.getString("auth_str"))
        assertEquals(1, cfg.getInt("up_mbps")); assertEquals(1, cfg.getInt("down_mbps"))
        assertEquals("127.0.0.1:10808", cfg.getJSONObject("socks5").getString("listen"))
        val cfg6 = UdpCustom.configJson(v6, "2001:db8::4", 10808, 50, 10, false)
        assertEquals("[2001:db8::4]:36712", cfg6.getString("server"))
    }

    // ---------------------------------------------------------------- DNS tunnels

    @Test fun dnsTunnelLinks() {
        val dnstt = roundTrip("rexdns://dnstt/user:p%40ss@server.example?ns=t.example.com" +
            "&res=1.1.1.1%3A53%2C%208.8.8.8%3A53&pubkey=abcd&mode=dot&fe=1&ql=150&par=3#DNS")
        assertEquals(listOf("1.1.1.1:53", "8.8.8.8:53"), dnstt.resList)
        assertTrue(dnstt.fast); assertEquals(3, dnstt.par)
        val vay = roundTrip("rexdns://vay/user:pass@server.example?ns=t.example.com" +
            "&res=https%3A%2F%2Fdns.google%2Fdns-query&pubkey=abcd&mode=doh&rt=cname&ql=200&rps=50#Vay")
        assertEquals("cname", vay.rtype); assertEquals(50, vay.rps)
        val slip = roundTrip("rexdns://slip/user:pass@server.example?ns=t.example.com&res=1.1.1.1%3A53&ka=1000&cc=dcubic&auth=1&gso=1#Slip")
        assertEquals(1000, slip.keep); assertEquals("dcubic", slip.cc); assertTrue(slip.authMode); assertTrue(slip.gso)
        val v2 = roundTrip("rexdns://v2dns/$uuid@server.example?ns=t.example.com&res=1.1.1.1%3A53&pubkey=abcd&par=2#V2DNS")
        // V2Ray + DNS outbound: VLESS to the local tunnel port, mux on
        val o = ob(v2, local = 10808)
        assertEquals("vless", o.getString("protocol"))
        assertEquals("127.0.0.1", o.getJSONObject("settings").getString("address"))
        assertTrue(o.getJSONObject("mux").getBoolean("enabled"))
        // SSH-over-DNS outbound: plain socks to the local helper
        assertEquals("socks", ob(dnstt, local = 10808).getString("protocol"))
        // nonsense values fall back instead of reaching the engine
        val bad = Node.parse("rexdns://vay/user:pass@server.example?ns=t.example.com&mode=bogus&rt=bogus&cc=bogus&par=99&ql=-5#Bad")!!
        assertEquals("udp", bad.dnsMode); assertEquals("txt", bad.rtype); assertEquals("bbr", bad.cc)
        assertEquals(4, bad.par); assertEquals(0, bad.qlen)
        assertNull(Node.parse("rexdns://bogus/user:pass@server.example?ns=t.example.com#X"))
        assertNull(Node.parse("rexdns://dnstt/user:pass@server.example#NoNs"))
        assertTrue(Helper.needs(dnstt)); assertTrue(Helper.needs(v2))
        assertFalse(Helper.needs(Node.parse("vless://$uuid@example.com:443?security=tls#V")!!))
    }

    @Test fun slipnetLink() {
        val f = MutableList(40) { "" }
        f[1] = "x_ssh"; f[2] = "vaydns"; f[3] = "t.example.com"; f[4] = "1.1.1.1:53:extra"
        f[11] = "pubhex"; f[12] = "user"; f[13] = "pass"; f[17] = "22"; f[19] = "server.example"; f[37] = "CNAME"
        val link = "slipnet://" + Base64.getEncoder().encodeToString(f.joinToString("|").toByteArray())
        val n = Node.parse(link)!!
        assertEquals("vay", n.type); assertEquals("t.example.com", n.ns); assertEquals("cname", n.rtype)
        assertEquals(22, n.port)
        roundTrip(n.toLink())   // port survives the rexdns:// form now
        val named = Node.parse("$link#My%20Tunnel")!!
        assertEquals("My Tunnel", named.name)
    }

    // ---------------------------------------------------------------- OpenVPN

    @Test fun ovpnConfRoundTrip() {
        val text = "# My OVPN\nclient\ndev tun\nproto udp\nremote vpn.example.com 1194 udp\n<ca>\nCERT\n</ca>\nauth-user-pass\n"
        val n = Node.ovpnConf(text, "")!!
        assertEquals("vpn.example.com", n.addr); assertEquals(1194, n.port); assertEquals("udp", n.net)
        assertEquals("My OVPN", n.name)
        val m = roundTrip(n.toLink())
        assertEquals(n.extra, m.extra)
        // http-proxy decides the address shown and forces tcp
        val px = Node.ovpnConf("client\ndev tun\nremote vpn.example.com 443 tcp\nhttp-proxy proxy.example 8080\n<ca>\nC\n</ca>\n", "")!!
        assertEquals("proxy.example", px.addr); assertEquals(8080, px.port); assertEquals("tcp", px.net)
        // remote inside a <connection> block, BOM, pull-filter is not "pull"
        val conn = Node.ovpnConf("\uFEFFclient\ndev tun\n<connection>\nremote a.example 1194 udp\n</connection>\n<ca>\nC\n</ca>\n", "")!!
        assertEquals("a.example", conn.addr)
        assertNull(Node.ovpnConf("dev tun\nremote a.example 1194 udp\npull-filter ignore route\n<ca>\nC\n</ca>\n", ""))
        assertNull(Node.ovpnConf("client\ndev tun\n<ca>\nC\n</ca>\n", ""))   // no remote
    }

    @Test fun ovpnCleanExtras() {
        val cleaned = Ovpn.clean(
            "client\n" +
            "<connection>\nremote a.example 1194 udp\nup /tmp/evil.sh\nproto udp\n</connection>\n" +
            "<auth-user-pass>\nuser1\npass1\n</auth-user-pass>\n" +
            "providers /tmp/evil.so\n" +
            "http-proxy proxy.example 8080 /sdcard/auth.txt basic\n" +
            "http-proxy proxy2.example 8080 auto-nct\n" +
            "socks-proxy 127.0.0.1 1080 /sdcard/auth.txt\n" +
            "dev /dev/net/tun\ndev tun\n" +
            "route-nopull\npull-filter ignore route\nremote-cert-ku a0\n" +
            "push \"redirect-gateway def1\"\n" +
            "auth-user-pass /sdcard/pass.txt\n"
        )
        assertTrue(cleaned.contains("<connection>"))
        assertTrue(cleaned.contains("remote a.example 1194 udp"))
        assertFalse(cleaned.contains("evil.sh"))
        assertTrue(cleaned.contains("<auth-user-pass>"))
        assertTrue(cleaned.contains("user1"))
        assertFalse(cleaned.contains("providers"))
        assertFalse(cleaned.contains("auth.txt"))
        assertTrue(cleaned.contains("http-proxy proxy.example 8080"))
        assertTrue(cleaned.contains("http-proxy proxy2.example 8080 auto-nct"))
        assertTrue(cleaned.contains("socks-proxy 127.0.0.1 1080"))
        assertFalse(cleaned.contains("/dev/net/tun"))
        assertTrue(cleaned.lines().any { it.trim() == "dev tun" })
        assertTrue(cleaned.contains("route-nopull"))
        assertTrue(cleaned.contains("pull-filter ignore route"))
        assertTrue(cleaned.contains("remote-cert-ku a0"))
        assertFalse(cleaned.contains("push"))
        assertFalse(cleaned.contains("pass.txt"))
        // a kept block ends only at its own tag: a stray </key> inside <ca> does not end it early
        val stray = Ovpn.clean("client\n<ca>\nCERT\n</key>\nMORECERT\n</ca>\nup /tmp/evil2.sh\n")
        assertTrue(stray.contains("MORECERT"))
        assertFalse(stray.contains("evil2"))
        // prefix/network helpers
        assertEquals(24, Ovpn.prefix("255.255.255.0"))
        assertEquals(32, Ovpn.prefix("255.255.255.255"))
        assertEquals("10.8.0.0", Ovpn.network("10.8.0.5", 24))
        assertEquals("192.168.1.128", Ovpn.network("192.168.1.200", 25))
    }

    // ---------------------------------------------------------------- malformed / many

    @Test fun malformedInputsReturnNull() {
        for (bad in listOf("", " ", "vless://", "vmess://!!!", "ss://", "hysteria2://", "wireguard://",
            "rexdns://x/", "socks://", "http://", "udpcustom://", "not a link", "trojan://pw@example.com:abc",
            "vless://$uuid@example.com:notaport?security=tls", "ovpn://aGVsbG8=", "slipnet://aGVsbG8=")) {
            assertNull("expected null for '$bad'", Node.parse(bad))
        }
        assertTrue(Node.parseMany("").isEmpty())
        assertTrue(Node.parseMany("hello world").isEmpty())
    }

    @Test fun parseManyForms() {
        val sub = Base64.getEncoder().encodeToString(
            "vless://$uuid@example.com:443?security=tls#A\ntrojan://pw@example.com:443#B".toByteArray())
        assertEquals(listOf("vless", "trojan"), Node.parseMany(sub).map { it.type })
        assertEquals(2, Node.parseMany("vless://$uuid@example.com:443?security=tls#A trojan://pw@example.com:443#B").size)
        // one link per line keeps a literal space in the name
        val named = Node.parseMany("vless://$uuid@example.com:443?security=tls#My Server\ntrojan://pw@example.com:443#B")
        assertEquals("My Server", named[0].name)
        assertEquals(2, Node.parseMany("example.com:36712@user:pass\nother.example:36712@user2:pass2").size)
        // a bad line does not take the good ones down with it
        assertEquals(1, Node.parseMany("[abc@user:pass\nvless://$uuid@example.com:443?security=tls#A").size)
    }
}
