<h1 align="center">
  <a href="https://mediamtx.org">
    <img src="logo.png" alt="MediaMTX">
  </a>

  <br>
  <br>

[![Website](https://img.shields.io/badge/website-mediamtx.org-1c94b5)](https://mediamtx.org)
[![Test](https://github.com/bluenviron/mediamtx/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/bluenviron/mediamtx/actions/workflows/test.yml?query=branch%3Amain)
[![Lint](https://github.com/bluenviron/mediamtx/actions/workflows/lint.yml/badge.svg?branch=main)](https://github.com/bluenviron/mediamtx/actions/workflows/lint.yml?query=branch%3Amain)
[![CodeCov](https://codecov.io/gh/bluenviron/mediamtx/branch/main/graph/badge.svg)](https://app.codecov.io/gh/bluenviron/mediamtx/tree/main)
[![Release](https://img.shields.io/github/v/release/bluenviron/mediamtx)](https://github.com/bluenviron/mediamtx/releases)
[![Docker Hub](https://img.shields.io/badge/docker-bluenviron/mediamtx-blue)](https://hub.docker.com/r/bluenviron/mediamtx)

</h1>

<br>

> ## 🌐 THIS VERSION HAS A WEB PORTAL GUI
>
> **This fork of MediaMTX includes a built-in web portal GUI that upstream MediaMTX does not have.**
> No terminal needed: add cameras and streams, change settings, and manage users
> from a browser page. The portal is **LAN-only** — it only answers devices on your
> local network (public internet IPs get `403`), so your settings stay protected.
> It is off by default; enable it with `portal: true` in `mediamtx.yml` (or
> `MTX_PORTAL=true`), then open `http://<local-ip>:9995`.
> Full details: [Web portal GUI](#web-portal-gui-this-fork) below.

_MediaMTX_ is a ready-to-use and zero-dependency live media server and media proxy that allows to publish, read, proxy, record and playback real-time video and audio streams. It has been conceived as a "media router" that routes media streams from one end to the other, with a focus on efficiency and portability.

<div align="center">

| [Install](https://mediamtx.org/docs/kickoff/install) | [Documentation](https://mediamtx.org/docs/kickoff/introduction) |
| ---------------------------------------------------- | --------------------------------------------------------------- |

</div>

<h3>Features</h3>

- [Publish streams](https://mediamtx.org/docs/features/publish-and-read) to the server with Media-over-QUIC, SRT, WebRTC, RTSP, RTMP, HLS, MPEG-TS, RTP, using FFmpeg, GStreamer, OBS Studio, Python , Golang, Unity, Web browsers, Raspberry Pi Cameras and more.
- [Read streams](https://mediamtx.org/docs/features/publish-and-read) from the server with Media-over-QUIC, SRT, WebRTC, RTSP, RTMP, HLS, using FFmpeg, GStreamer, VLC, OBS Studio, Python , Golang, Unity, Web browsers and more.
- Streams are automatically converted from a protocol to another
- Serve several streams at once in separate paths
- Reload the configuration without disconnecting existing clients (hot reloading)
- [Serve always-available streams](https://mediamtx.org/docs/features/always-available) even when the publisher is offline
- [Record streams](https://mediamtx.org/docs/features/record) to disk in fMP4 or MPEG-TS format
- [Playback recorded streams](https://mediamtx.org/docs/features/playback) from disk
- [Authenticate](https://mediamtx.org/docs/features/authentication) users with internal, HTTP or JWT authentication
- [Forward streams](https://mediamtx.org/docs/features/forward) to other servers
- [Proxy requests](https://mediamtx.org/docs/features/proxy) to other servers
- [Control](https://mediamtx.org/docs/features/control-api) the server through the Control API
- **Web portal GUI (this fork)** — manage streams, settings and users from a LAN-only browser page instead of editing `mediamtx.yml` in a terminal; see [Web portal GUI](#web-portal-gui-this-fork) below
- [Extract metrics](https://mediamtx.org/docs/features/metrics) from the server in a Prometheus-compatible format
- [Monitor performance](https://mediamtx.org/docs/features/monitor-performance) to investigate CPU and RAM consumption
- [Run hooks](https://mediamtx.org/docs/features/hooks) (external commands) when clients connect, disconnect, read or publish streams
- Compatible with Linux, Windows and macOS, does not require any dependency or interpreter, it's a single executable
- ...and many [others](https://mediamtx.org/docs/kickoff/introduction).

<h3>Web portal GUI (this fork)</h3>

> **This fork adds a built-in web portal GUI** that upstream MediaMTX does not have.
> Instead of editing `mediamtx.yml` in a terminal, you manage streams, settings and
> users from a browser page. Everything else — protocols, defaults, streaming
> behavior — is stock MediaMTX.

The portal is **off by default**. Enable it with one line in `mediamtx.yml`
(or the `MTX_PORTAL=true` environment variable), then open it from a device on
your local network:

```yml
portal: true
portalAddress: :9995
```

```
http://<local-ip>:9995
```

Portal pages:

- **Dashboard** — live streams, online/offline, reader count, recording state,
  and HLS / WebRTC / RTSP watch links.
- **Streams** — add, edit and delete streams: RTSP camera, publisher (someone
  pushes to it), RTMP / HLS / SRT source, or redirect. Includes on-demand,
  recording, max readers, and a **Forward to** field (see below).
- **Settings** — protocol servers on/off and their addresses (RTSP, RTMP, HLS,
  WebRTC, SRT, MoQ, API, metrics, playback), log level, timeouts, and the
  portal's own address / username / password.
- **Users** — `authInternalUsers`: who may publish, read, play back or use the
  API, optionally restricted to one path and/or allowed IPs.
- **Advanced** — the raw `mediamtx.yml` in a text editor, for anything the
  forms don't cover.

How saving works: every save is validated first (a bad value is rejected and
nothing changes), the previous file is copied to `mediamtx.yml.bak`, the new
file is written, and MediaMTX hot-reloads it. Changes apply immediately **and**
survive restarts, because they are written to `mediamtx.yml` itself — unlike the
Control API, which only changes runtime settings. Note: the first portal save
strips blank lines from `mediamtx.yml`; comments and settings are kept.

Security: the portal only answers **local-network** clients (loopback, private
LAN addresses, link-local, and CGNAT/Tailscale addresses). A public internet IP
gets `403`, and requests with a public hostname in the `Host` header are
rejected too (DNS-rebinding protection). Do **not** port-forward the portal.
Saved secrets are never sent to the browser: passwords, passphrases, tokens
and credentials embedded in URLs are shown as `<redacted>` in every portal
view (including the raw editor), and leaving a `<redacted>` placeholder
unchanged on save keeps the saved secret — type a new value to change it.
That said, without a login **any device on the local network can still view
and change settings**, so set both `portalUser` and `portalPass` to require
a login; the portal shows a warning banner until you do.
`portalAllowRemote: true` lets non-LAN clients in and requires a
username/password; leave it `false` unless you really mean it.

#### Forwarding a camera from another house (friend's camera setup)

The Streams form has a **Forward to** field: one destination URL per line,
blank = no forwarding. It shows in the streams list ("forwarding → …"),
survives edits, and clearing the box removes forwarding. This was tested end
to end: a camera added through the portal with an SRT forward produced the
correct `forward:` entry in `mediamtx.yml`.

The idea: MediaMTX at the friend's place pulls his camera over his LAN, then
forwards the stream to your MediaMTX. The forward is an **outbound** connection
from his side, so **he opens no ports** and nothing of his is exposed. His
portal stays LAN-only at his house; yours stays LAN-only at yours. Use **SRT**
for the hop between houses: it is built for video over the public internet,
handles packet loss and jitter far better than RTSP-over-internet, and supports
an encryption passphrase so strangers can't publish into your server.

**Step 1 — your end first (receiving side):**

1. In your portal, add a stream named e.g. `friendcam`, type **Publisher**.
2. Protect it. Don't leave your SRT port open to the world. Either:
   - set an SRT publish passphrase on the path (10–79 characters) in the
     Advanced tab — the Streams form has no passphrase field yet:

     ```yml
     paths:
       friendcam:
         source: publisher
         srtPublishPassphrase: pick-a-long-secret
     ```

   - and/or create a publish user in the Users tab restricted to that path,
     in which case the stream ID becomes
     `publish:friendcam:username:password`.
3. Forward **UDP 8890** on your router to the MediaMTX box. Skip this if you
   two use Tailscale/WireGuard between houses — then use the tunnel address
   instead of your public address and open nothing.

**Step 2 — his end (sending side):**

1. Install this fork there and enable the portal (`portal: true`), same as above.
2. In his portal, add his camera as an **RTSP** stream, e.g.
   `rtsp://user:pass@192.168.1.50/stream`. Use the camera's **sub-stream**
   (lower resolution/bitrate) if his upload bandwidth is tight — MediaMTX
   does not compress, so the stream's bitrate is his upload usage, 24/7
   while it forwards.
3. In **Forward to**, paste (passphrase must match Step 1 exactly):

   ```
   srt://your-public-address:8890?streamid=publish:friendcam&passphrase=pick-a-long-secret
   ```

4. Save. The stream should show up online on your Dashboard, watchable and
   recordable like your own cameras (WebRTC/HLS watch links, VLC, recording
   toggle on your `friendcam` path).

**Troubleshooting:**

- Nothing arrives: check the passphrase matches on both ends (10–79 chars),
  the stream name in `streamid=publish:<name>` matches your path name, and
  UDP 8890 really reaches your box (router forward + firewall). SRT is UDP,
  not TCP — a TCP-only forward will not work.
- Stream connects but stutters: his upload is the ceiling. Switch the source
  to the camera sub-stream or lower its bitrate in the camera settings.
- Works on LAN test but not from his house: test the forward first between
  two machines on your own LAN with the LAN address, then swap in the public
  address — that separates config mistakes from router/NAT problems.
- Camera works in VLC but not in the browser: the camera is probably H.265.
  MediaMTX remuxes, it does not transcode; set the camera (or sub-stream)
  to H.264 for browser viewing.

> Reminder to future me: when ready to do the friend's install, ask Muse for
> the exact values to paste into both portals (camera model + what box it
> runs on). And when syncing this fork with upstream, never choose GitHub's
> "discard commits" option — that deletes the portal. Resolve conflicts and
> re-test instead.

#### Start on boot (systemd, Linux)

Running `./mediamtx mediamtx.yml` in a terminal is manual: it stops on
Ctrl+C, when the terminal closes, and on reboot. For a permanent install,
run it as a systemd service so it starts on boot and restarts if it crashes:

```bash
# stop the manual run first (Ctrl+C), then:
useradd --system --home /opt/mediamtx --shell /usr/sbin/nologin mediamtx 2>/dev/null || true
mkdir -p /opt/mediamtx
cp mediamtx mediamtx.yml /opt/mediamtx/
chown -R mediamtx:mediamtx /opt/mediamtx
chmod 755 /opt/mediamtx/mediamtx

cat > /etc/systemd/system/mediamtx.service <<'UNIT'
[Unit]
Description=MediaMTX (with web portal)
After=network-online.target
Wants=network-online.target

[Service]
User=mediamtx
WorkingDirectory=/opt/mediamtx
ExecStart=/opt/mediamtx/mediamtx /opt/mediamtx/mediamtx.yml
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable --now mediamtx
systemctl status mediamtx
```

Useful commands afterwards: `systemctl restart mediamtx`,
`systemctl stop mediamtx`, and `journalctl -u mediamtx -f` for live logs.
The service user must be able to write `/opt/mediamtx` — the portal edits
`mediamtx.yml` (and its `.bak`) there, and recordings land there by default.
