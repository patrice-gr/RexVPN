# Third-party notices

ReX VPN's own code is under the [GNU General Public License v3.0](LICENSE) (GPL-3.0). The app bundles or
builds the following third-party components, which remain under their own
licenses. This file is a summary for convenience; the upstream license texts
govern.

| Component | Used for | License | Upstream |
|-----------|----------|---------|----------|
| Xray-core (via AndroidLibXrayLite) | VLESS / VMess / Trojan / Shadowsocks / SOCKS / HTTP engine | MPL-2.0 | https://github.com/XTLS/Xray-core · https://github.com/2dust/AndroidLibXrayLite |
| OpenVPN 2.6 | OpenVPN engine | GPL-2.0 | https://github.com/OpenVPN/openvpn |
| OpenSSL 3.0 | TLS/crypto for OpenVPN | Apache-2.0 | https://github.com/openssl/openssl |
| Hysteria (v1 client, UDP Custom) | UDP Custom engine | MIT | https://github.com/apernet/hysteria |
| dnstt | SlowDNS tunnel | BSD-style (see upstream) | https://www.bamsoftware.com/software/dnstt/ |
| VayDNS | DNS tunnel | See upstream | https://github.com/net2share/vaydns |
| Slipstream (slipstream-rust) | DNS tunnel | See upstream | https://github.com/Mygod/slipstream-rust |
| JSch (mwiede fork) | SSH client | BSD-3-Clause | https://github.com/mwiede/jsch |
| ZXing (zxing-android-embedded) | QR scanning | Apache-2.0 | https://github.com/journeyapps/zxing-android-embedded |
| AndroidX libraries | UI | Apache-2.0 | https://developer.android.com/jetpack/androidx |

Notes:

- The OpenVPN engine is GPL-2.0. It is built from unmodified upstream source
  (plus a small Android build patch in `tools/ovpn_patch.py`) and shipped as a
  separate native binary (`libovpn.so`) that the app runs as its own process;
  its source is available from the upstream repository above.
- Xray-core is MPL-2.0; its source is available from the upstream repository
  above.
- Geo domain lists used by the routing rules are downloaded at runtime from
  their public upstream releases and remain under their respective licenses.
