# HelixServer

HelixServer is the relay server of [HelixTether](../README.md). It connects a Commander and a Probe that cannot reach each other directly, for example because they are behind different routers.

HelixTether has a default server built in. It is for the stage before you set up your own server, and for people who usually use HelixTether within their own LAN and go through a server only occasionally. It is run with a fairly low limit on simultaneous connections. If you use HelixTether across routers regularly, run your own server.

- **It cannot read the traffic.** Commander and Probe use mutual TLS end to end. The server only forwards the encrypted data.
- **It can also introduce direct connections.** If a Probe is reachable from the internet, the server tells its paired Commanders the address, and they connect without the relay.
- **It is small.** It runs on Node.js, and its only runtime dependency is `ws`.

The server does see connection information: IP addresses and ports, PC names, Probe IDs and certificate fingerprints. Protect its logs and its data directory accordingly. The data directory holds `registry.json`, with the addresses of directly reachable Probes and the fingerprints of their paired Commanders.

## Requirements

- Node.js 20 or later
- A domain name, and a reverse proxy that terminates TLS and supports WebSocket. Its certificate must be trusted by Windows; the HelixTether app has no setting to accept a self-signed certificate
- A Linux server with systemd, if you want to use the files in [deploy/](deploy/)

## Build and test

```sh
npm ci
npm test
```

`npm test` also builds the server into `dist/`. To build only, use `npm run build`.

## Try it locally

```sh
HELIX_RELAY_NAME=127.0.0.1:8080 npm start
```

In another terminal:

```sh
curl http://127.0.0.1:8080/health
```

## Deploy

1. Build the server. Then run `npm prune --omit=dev`, and copy `dist/`, `package.json` and `node_modules/` to `/opt/helixserver`.
2. Copy [deploy/helixserver.env.example](deploy/helixserver.env.example) to `/etc/helixserver/prod.env`, and set `HELIX_RELAY_NAME`.
3. Create the service user, and install [deploy/helixserver@.service](deploy/helixserver@.service). The commands are in the comments at the top of the file. The unit runs `/usr/bin/node`; if Node.js is installed somewhere else, change `ExecStart`. Because of `ProtectHome=true`, a Node.js installed under a home directory (for example with nvm) cannot be used.
4. Set up the reverse proxy.
5. In HelixTether on the PC running Probe, open **Advanced settings** in the **Probe** tab, enter the public name of your server in **Custom server**, and click **Apply**. Turn on **Allow connections over the internet** (off by default). Then issue a connection token, click **Copy connection token (over the internet)**, and pair Commander with it. The token contains the server name, so Commander needs no other setting. Commanders that were paired over the internet through another server must be paired again.

### Reverse proxy

Keep HelixServer on `127.0.0.1`, and do not expose it to the internet without TLS. Example for nginx:

```nginx
server {
    listen 443 ssl;
    server_name relay.example.org;
    # ssl_certificate and ssl_certificate_key go here

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
```

The idle timeout must be longer than 30 seconds, because the server sends a ping every 30 seconds.

## Settings

All settings are environment variables. These are the main ones. The other common settings are described in [deploy/helixserver.env.example](deploy/helixserver.env.example). The complete list of limits is `LIMIT_SPECS` in [src/limits.ts](src/limits.ts).

| Variable | Default | Meaning |
|---|---|---|
| `HELIX_RELAY_NAME` | (required) | Public name of the server. Use `host:port` if the public port is not 443 |
| `HELIX_RELAY_HOST` | `127.0.0.1` | Address to listen on |
| `HELIX_RELAY_PORT` | `8080` | Port to listen on |
| `HELIX_RELAY_TRUST_PROXY` | `1` | Use `X-Forwarded-For` for connections from loopback |
| `HELIX_RELAY_LOG_DIR` | none | Directory for daily log files |
| `HELIX_RELAY_MAX_CONNECTIONS` | `1000` | Maximum number of WebSocket connections |
| `HELIX_RELAY_MAX_PROBES` | `200` | Maximum number of Probes connected to the server for relaying. This and the next limit are usually reached first |
| `HELIX_RELAY_MAX_SESSIONS` | `64` | Maximum number of relayed sessions |

## Troubleshooting

- **The server does not start:** `HELIX_RELAY_NAME` is missing or invalid.
- **Every Probe is refused:** the app shows "Authentication with the server failed", and the server log has `register_refused`. If its `reason` is `signature`, `HELIX_RELAY_NAME` differs from the name the clients connect to; the name is part of what a Probe signs. If it is `secret`, `HELIX_RELAY_SECRET` is set. The HelixTether app has no setting for this secret, so leave it unset.
- **All clients count as one IP address:** the proxy does not send `X-Forwarded-For`, or it runs on another machine. The header is used only for connections from loopback.
- **A connection from a web browser is rejected:** this is intended. Requests with an `Origin` header are refused.

[tools/](tools/) contains a sample script that sends a notification when a limit is reached.

## License

[Apache License 2.0](LICENSE)
