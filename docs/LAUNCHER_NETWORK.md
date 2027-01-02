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
extension imports and updates, the search and icons of the extension market,
and the billing API (ProxyShard).

Never through it, on purpose:

- Browser profiles, which use their own proxy binding.
- Proxy tests and the geo lookup of a profile without a proxy, which must show
  the real location.
- Local calls: the automation API health probe, DevTools (CDP), the GPU probe
  and the proxy relay.
- Profile HTTP sessions (`http_session`), which follow the profile's proxy.

## Notes

- SOCKS5 proxies resolve names on the proxy side (`socks5h`), for the update
  check as well.
- The setting fails closed. If a proxy is chosen but cannot be used (it was
  deleted, it goes through another proxy first, the proxy list or
  `settings.json` cannot be read, or its host is not a valid address), the Launcher's own requests are refused with "Launcher
  network proxy is unavailable" instead of going out directly, one line is
  logged, and Settings shows the problem. Pick another proxy or Direct and
  save to continue. Only "Direct" connects without a proxy.
- Requests made by web pages inside the Launcher window or by your browser
  profiles are not Launcher requests and are not covered.
