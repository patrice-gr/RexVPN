# Security policy

## Reporting a vulnerability

Please report security issues privately first if you can — use GitHub's
**Report a vulnerability** button under the repository's *Security* tab
(private vulnerability reporting). If that isn't available, open an issue
describing the problem **without** posting passwords, private keys, or live
server credentials.

Please include: app version, Android version, the protocol/feature involved,
and steps to reproduce.

## Supported versions

Only the latest public release is supported. Test pre-releases are not supported
once a newer release exists.

## Security notes

- Release APKs are signed with ReX VPN's own signing key and obfuscated with
  R8. Only download APKs from this repository's Releases page; the in-app
  update only takes files from there and checks their signature.
- Locked configs are obfuscation/access control, not strong secrecy — the key
  ships in the APK. See the README for the honest details.
- SSH host keys are pinned on first use; self-signed subscription certificates
  require your explicit fingerprint confirmation before pinning.
- Proxy tethering has no password: while it is on, anyone on your hotspot/Wi-Fi
  can use the proxy. Turn it on only on a network you trust.
