# Launcher network

By default the Launcher connects to the internet directly for its own
requests (update checks, engine and fingerprint downloads, the MCP package,
extension imports, the billing API). Settings > Launcher network can send
those requests through one saved proxy instead.

The choice is stored as `launcher_proxy_id` in `settings.json`. Empty means
direct, which is how older settings files load.

## Migrating from an `HTTPS_PROXY` wrapper

If you used to start the Launcher from a script that set `HTTPS_PROXY`:

1. Add the proxy to the proxy list if it is not there yet.
2. Open Settings > Launcher network, pick that proxy and save.
3. Remove the wrapper shortcut and start the Launcher normally.

While "Direct" is selected the environment variables are still honoured, so
the wrapper keeps working until you switch.

## What goes through the proxy

Through the chosen proxy: update check and update download, runtime manifest,
engine, Widevine and fingerprint archive downloads, MCP package download,
extension imports and the billing API (ProxyShard).

Never through it, on purpose:

- Browser profiles, which use their own proxy binding.
- Proxy tests and the geo lookup of a profile without a proxy, which must show
  the real location.
- Local calls: the automation API health probe, DevTools (CDP), the GPU probe
  and the proxy relay.
- Profile HTTP sessions (`http_session`), which follow the profile's proxy.

## Notes

- SOCKS5 proxies resolve names on the proxy side (`socks5h`).
- If the chosen proxy is deleted, the Launcher connects directly, logs one
  line, and Settings shows that the selection is gone.
- Requests made by web pages inside the Launcher window or by your browser
  profiles are not Launcher requests and are not covered.
