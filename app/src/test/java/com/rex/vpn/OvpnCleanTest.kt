package com.rex.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Ovpn.clean: allowlist-based sanitizing of an imported .ovpn file. Dangerous directives
 * (run programs / open sockets / change identity) and external file-reference directives
 * are stripped; inline <ca>...</ca> style blocks and safe directives are kept.
 */
class OvpnCleanTest {

    private fun linesOf(cleaned: String): List<String> =
        cleaned.lines().map { it.trim() }.filter { it.isNotEmpty() }

    private fun assertKept(cleaned: String, line: String) {
        assertTrue("expected line kept: '$line' in:\n$cleaned", linesOf(cleaned).contains(line))
    }

    private fun assertStripped(cleaned: String, marker: String) {
        assertFalse("expected '$marker' stripped from:\n$cleaned", cleaned.contains(marker))
    }

    @Test
    fun dangerousDirectivesAreStripped() {
        val dangerous = listOf(
            "up /tmp/evil-up.sh",
            "down /tmp/evil-down.sh",
            "plugin /tmp/evil-plugin.so",
            "management 127.0.0.1 7505",
            "management-client",
            "management-hold",
            "script-security 2",
            "config /tmp/evil-other.conf",
            "cd /tmp/evil-dir",
            "chroot /tmp/evil-chroot",
            "user eviluser",
            "group evilgroup",
            "log /tmp/evil.log",
            "log-append /tmp/evil-append.log",
            "status /tmp/evil-status.txt",
            "daemon",
            "writepid /tmp/evil.pid",
            "route-up /tmp/evil-route-up.sh",
            "route-pre-down /tmp/evil-route-pre-down.sh",
            "ipchange /tmp/evil-ipchange.sh",
            "learn-address /tmp/evil-learn.sh",
            "tls-verify /tmp/evil-verify.sh",
            "auth-user-pass-verify /tmp/evil-auth.sh via-env",
            "client-connect /tmp/evil-connect.sh",
            "client-disconnect /tmp/evil-disconnect.sh",
            "dev-node /dev/evil-tun",
            "iproute /tmp/evil-iproute",
            "syslog evil-tag"
        )
        val input = (listOf("client", "dev tun", "remote vpn.example.com 1194 udp") + dangerous)
            .joinToString("\n")
        val cleaned = Ovpn.clean(input)

        for (line in dangerous) {
            // The directive name is the first token; none of its line may survive.
            assertStripped(cleaned, line)
        }
        // Unique markers from the dangerous lines must be gone entirely.
        for (marker in listOf("evil-up", "evil-plugin", "7505", "evil-other.conf", "eviluser",
            "evil.log", "evil-status", "evil.pid", "evil-verify", "evil-tun")) {
            assertStripped(cleaned, marker)
        }
        // The safe lines around them survive.
        assertKept(cleaned, "client")
        assertKept(cleaned, "dev tun")
        assertKept(cleaned, "remote vpn.example.com 1194 udp")
    }

    @Test
    fun externalFileReferenceDirectivesAreStripped() {
        val fileRefs = listOf(
            "ca /sdcard/ca-file.crt",
            "cert /sdcard/client-cert.crt",
            "key /sdcard/client-key.key",
            "pkcs12 /sdcard/client-bundle.p12",
            "tls-auth /sdcard/ta-file.key 1",
            "tls-crypt /sdcard/tc-file.key",
            "crl-verify /sdcard/crl-file.pem",
            "auth-user-pass /sdcard/pass-file.txt",
            "secret /sdcard/secret-file.txt",
            "extra-certs /sdcard/extra-file.pem"
        )
        val input = (listOf("client", "dev tun", "remote vpn.example.com 1194 udp") + fileRefs)
            .joinToString("\n")
        val cleaned = Ovpn.clean(input)

        for (line in fileRefs) assertStripped(cleaned, line)
        for (marker in listOf("ca-file", "client-cert", "client-key", "client-bundle",
            "ta-file", "tc-file", "crl-file", "pass-file", "secret-file", "extra-file")) {
            assertStripped(cleaned, marker)
        }
        assertKept(cleaned, "client")
        assertKept(cleaned, "remote vpn.example.com 1194 udp")
    }

    @Test
    fun bareAuthUserPassWithoutFileIsKept() {
        // Only the file-argument form reads a file; the bare form just prompts.
        val cleaned = Ovpn.clean("client\nauth-user-pass\nremote vpn.example.com 1194 udp\n")
        assertKept(cleaned, "auth-user-pass")
    }

    @Test
    fun inlineBlocksAreKept() {
        val input = """
            client
            dev tun
            remote vpn.example.com 1194 udp
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGVEYXRhSGVyZQ==
            -----END CERTIFICATE-----
            </ca>
            <cert>
            -----BEGIN CERTIFICATE-----
            Q2xpZW50Q2VydGlmaWNhdGVEYXRhSGVyZQ==
            -----END CERTIFICATE-----
            </cert>
            <key>
            -----BEGIN PRIVATE KEY-----
            UHJpdmF0ZUtleURhdGFIZXJl
            -----END PRIVATE KEY-----
            </key>
            <tls-crypt>
            -----BEGIN OpenVPN Static key V1-----
            abcdef0123456789abcdef0123456789
            -----END OpenVPN Static key V1-----
            </tls-crypt>
        """.trimIndent()
        val cleaned = Ovpn.clean(input)

        for (line in listOf(
            "<ca>", "</ca>", "<cert>", "</cert>", "<key>", "</key>", "<tls-crypt>", "</tls-crypt>",
            "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----",
            "MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGVEYXRhSGVyZQ==",
            "Q2xpZW50Q2VydGlmaWNhdGVEYXRhSGVyZQ==",
            "-----BEGIN PRIVATE KEY-----", "UHJpdmF0ZUtleURhdGFIZXJl", "-----END PRIVATE KEY-----",
            "-----BEGIN OpenVPN Static key V1-----", "abcdef0123456789abcdef0123456789",
            "-----END OpenVPN Static key V1-----"
        )) {
            assertKept(cleaned, line)
        }
    }

    @Test
    fun inlineBlockContentIsKeptVerbatimEvenIfItLooksLikeADirective() {
        // Lines inside an inline block are key/cert material, not directives.
        val input = "client\n<ca>\nup this-is-inside-the-block\nplugin also-inside\n</ca>\nup /tmp/evil-outside.sh\n"
        val cleaned = Ovpn.clean(input)
        assertKept(cleaned, "up this-is-inside-the-block")
        assertKept(cleaned, "plugin also-inside")
        assertStripped(cleaned, "evil-outside")
    }

    @Test
    fun safeDirectivesAreKept() {
        val safe = listOf(
            "client",
            "dev tun",
            "proto udp",
            "remote vpn.example.com 1194 udp",
            "resolv-retry infinite",
            "nobind",
            "persist-key",
            "persist-tun",
            "cipher AES-256-GCM",
            "auth SHA256",
            "verb 3",
            "http-proxy proxy.example.com 8080",
            "socks-proxy 127.0.0.1 1080",
            "route 10.0.0.0 255.0.0.0",
            "dhcp-option DNS 1.1.1.1",
            "redirect-gateway def1",
            "tun-mtu 1500",
            "mssfix 1450",
            "keepalive 10 60",
            "ping 10",
            "ping-restart 60",
            "remote-cert-tls server",
            "verify-x509-name vpn.example.com name",
            "tls-version-min 1.2",
            "data-ciphers AES-256-GCM:AES-128-GCM",
            "compress lz4-v2"
        )
        val cleaned = Ovpn.clean(safe.joinToString("\n"))
        for (line in safe) assertKept(cleaned, line)
    }

    @Test
    fun safeDirectivesThatShareAPrefixWithStrippedOnesAreKept() {
        // persist-key is not key, auth is not auth-user-pass, remote-cert-tls is not cert.
        val cleaned = Ovpn.clean(
            "persist-key\nauth SHA256\nremote-cert-tls server\nkey /sdcard/client-key.key\n"
        )
        assertKept(cleaned, "persist-key")
        assertKept(cleaned, "auth SHA256")
        assertKept(cleaned, "remote-cert-tls server")
        assertStripped(cleaned, "client-key")
    }

    @Test
    fun leadingDashVariantsAreStripped() {
        val input = listOf(
            "client",
            "--up /tmp/dash-up.sh",
            "--down /tmp/dash-down.sh",
            "--plugin /tmp/dash-plugin.so",
            "--management 127.0.0.1 7506",
            "--script-security 2",
            "--config /tmp/dash-other.conf",
            "--ca /sdcard/dash-ca.crt",
            "--key /sdcard/dash-key.key",
            "--auth-user-pass /sdcard/dash-pass.txt",
            "remote vpn.example.com 1194 udp"
        ).joinToString("\n")
        val cleaned = Ovpn.clean(input)

        for (marker in listOf("dash-up", "dash-down", "dash-plugin", "7506", "dash-other",
            "dash-ca", "dash-key", "dash-pass", "--up", "--plugin", "--management", "--ca")) {
            assertStripped(cleaned, marker)
        }
        assertKept(cleaned, "client")
        assertKept(cleaned, "remote vpn.example.com 1194 udp")
    }

    @Test
    fun directiveMatchingIsCaseInsensitive() {
        val input = listOf(
            "CLIENT",
            "Dev tun",
            "REMOTE vpn.example.com 1194 udp",
            "UP /tmp/case-up.sh",
            "Plugin /tmp/case-plugin.so",
            "MaNaGeMeNt 127.0.0.1 7507",
            "SCRIPT-SECURITY 2",
            "Ca /sdcard/case-ca.crt",
            "KEY /sdcard/case-key.key",
            "Auth-User-Pass /sdcard/case-pass.txt",
            "--Up /tmp/case-dash-up.sh"
        ).joinToString("\n")
        val cleaned = Ovpn.clean(input)

        for (marker in listOf("case-up", "case-plugin", "7507", "case-ca", "case-key",
            "case-pass", "case-dash-up")) {
            assertStripped(cleaned, marker)
        }
        // Safe directives survive whatever their case (kept as written).
        assertKept(cleaned, "CLIENT")
        assertKept(cleaned, "Dev tun")
        assertKept(cleaned, "REMOTE vpn.example.com 1194 udp")
    }

    @Test
    fun unknownDirectivesAreStrippedByTheAllowlist() {
        val cleaned = Ovpn.clean(
            "client\nfrobnicate yes\nsome-made-up-option /tmp/whatever\nremote vpn.example.com 1194 udp\n"
        )
        assertStripped(cleaned, "frobnicate")
        assertStripped(cleaned, "some-made-up-option")
        assertKept(cleaned, "client")
        assertKept(cleaned, "remote vpn.example.com 1194 udp")
    }

    @Test
    fun leadingWhitespaceDoesNotHideADirective() {
        val cleaned = Ovpn.clean(
            "client\n   up /tmp/space-up.sh\n\tplugin /tmp/tab-plugin.so\n  remote vpn.example.com 1194 udp\n"
        )
        assertStripped(cleaned, "space-up")
        assertStripped(cleaned, "tab-plugin")
        assertKept(cleaned, "remote vpn.example.com 1194 udp")
    }

    @Test
    fun realisticConfigKeepsEssentialsAndDropsTheRest() {
        val input = """
            client
            dev tun
            proto udp
            remote vpn.example.com 1194 udp
            resolv-retry infinite
            nobind
            persist-key
            persist-tun
            cipher AES-256-GCM
            auth SHA256
            verb 3
            remote-cert-tls server
            up /tmp/evil-up.sh
            ca /sdcard/ca-file.crt
            <ca>
            -----BEGIN CERTIFICATE-----
            MIIBszCCAVmgAwIBAgIUQ2VydGlmaWNhdGVEYXRhSGVyZQ==
            -----END CERTIFICATE-----
            </ca>
            <tls-crypt>
            -----BEGIN OpenVPN Static key V1-----
            abcdef0123456789abcdef0123456789
            -----END OpenVPN Static key V1-----
            </tls-crypt>
        """.trimIndent()
        val cleaned = Ovpn.clean(input)

        for (line in listOf("client", "dev tun", "proto udp", "remote vpn.example.com 1194 udp",
            "resolv-retry infinite", "nobind", "persist-key", "persist-tun",
            "cipher AES-256-GCM", "auth SHA256", "verb 3", "remote-cert-tls server",
            "<ca>", "</ca>", "<tls-crypt>", "</tls-crypt>")) {
            assertKept(cleaned, line)
        }
        assertStripped(cleaned, "evil-up")
        assertStripped(cleaned, "ca-file")
    }
}
