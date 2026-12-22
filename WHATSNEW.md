# ReX VPN v1.0.31

- **Steadier connections**: OpenVPN stays up when you lock and unlock the phone, and small network changes no longer restart the VPN
- **WireGuard and HTTP proxy** configs connect and open websites
- **Subscriptions screen** with Update all, usage, sharing, and automatic updates
- **Smoother app**: config list, logs and Ping all

## Connections

- **Switching configs** shows "Switching…" until the new one is up; a tap on the connected config does nothing
- **STOP means stop**: nothing turns the VPN back on after you stopped it
- **Reconnect**: a dead server stops after your chosen number of tries; a wrong OpenVPN password stops with a clear message
- **SSH**: WebSocket modes follow what the server speaks; a silent server fails within 35 seconds with a reason
- **SOCKS5**: quiet connections such as chats and notifications stay open, and website names are looked up by the server
- **Games over SSH / SOCKS**: long sessions stay clean
- **VayDNS**: query length 253 by default, also read from links; **Slipstream** uses its engine's own keep-alive
- **Default DNS** is 8.8.8.8 and 8.8.4.4 (your own choice stays)

## Configs and subscriptions

- **Paste, QR and import** take you to what you added, and it blinks
- **Subscriptions** in the side bar: update, share, edit or delete each one; automatic update every 1440 minutes, or the time you set
- A refresh keeps your order, your chosen config and its usage; deleted configs stay deleted
- **Edit the connected config** or a connection setting, then tap **Apply** to reconnect with it

## App

- **Ping** in the bottom bar, on the card and in the log is the same number
- **Logs** start clean at every connection; OpenVPN shows each step
- **New look**: pure white and pure black themes
- **Updates** keep the APK in your Download folder, go on after a lost connection, and check the file before installing
- **Proxy tethering** shows its SOCKS5 and HTTP addresses, with ports you can change and no password
- **Less battery** with the screen off
- The kill switch and the speed test are gone; Android's own Always-on VPN setting is linked in Settings

## Privacy and safety

- Username, password and TLS SNI never show in the log
- Configs are always saved encrypted, with a message on the screen if the phone's secure storage has a problem
- The end date of a locked config follows real internet time
- Every build contains every protocol's engine, built from exact pinned versions
