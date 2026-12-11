# Web portal

The web portal is a small browser page built into MediaMTX that replaces terminal editing of `mediamtx.yml`. From it you can see live streams and watch links, add, edit and delete streams (publisher, RTSP/RTMP/HLS/SRT source or redirect), toggle protocol servers and their addresses, manage internal users, and edit the raw YAML file with validation.

The portal is disabled by default and does not change any streaming behavior. Enable it with one line in `mediamtx.yml`:

```yml
portal: true
```

or with an environment variable, without touching the file:

```sh
MTX_PORTAL=true ./mediamtx
```

Then open `http://<local-ip>:9995` from a browser on the local network (for example `http://192.168.1.10:9995`). The listen address can be changed with `portalAddress`.

## Local network only

By default the portal only answers clients on the local network: loopback, private (RFC1918 / ULA), link-local and CGNAT `100.64.0.0/10` addresses (which includes Tailscale). Connections from public IP addresses are rejected with `403`, and the check uses the real connection address — `X-Forwarded-For` is never trusted. Do not port-forward the portal port; it can change the whole configuration.

Optionally, require a login with HTTP basic authentication:

```yml
portalUser: admin
portalPass: change-me
```

Both must be set, or both left empty. `portalAllowRemote: true` additionally allows public IP addresses, and is only accepted when a username and password are set; this is not recommended.

Saved secrets are never sent to the browser: passwords, passphrases, tokens and credentials embedded in URLs (camera sources, forward destinations, SRT parameters) are shown as `<redacted>` in every portal view, including the raw YAML editor. Leaving a `<redacted>` placeholder unchanged when saving keeps the saved secret; typing a new value changes it. Without a login, however, any device on the local network can still view and change settings, so setting a username and password is recommended — the portal shows a warning banner until one is set.

## Persistence and hot reload

Every change made in the portal is written to `mediamtx.yml` itself, so it persists across restarts, and the existing configuration watcher hot-reloads it, so it applies immediately without restarting MediaMTX. Before saving, the new file is validated: an invalid change is rejected, shown in the page, and the file on disk is left untouched. The previous version of the file is kept next to it as `mediamtx.yml.bak`. Comments in the file are preserved.

If MediaMTX was started without a configuration file, the portal still shows the dashboard, but editing is disabled since there is no file to write to.

Changing the portal address, username, password or `portalAllowRemote` restarts the portal on the new settings; reconnect at the new address if you changed it.
