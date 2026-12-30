# Authentication & API Security

Leetha includes token-based authentication for securing the web dashboard and REST API when exposed beyond localhost.

## When Auth Is Enabled

Authentication is **automatically enabled** when the web server binds to a non-localhost address (e.g., `0.0.0.0`). It is **disabled** when bound to `127.0.0.1` or `::1`.

Use `--auth` to require sign-in on a loopback address. The `--no-auth` flag disables authentication even on a network-facing address.

## Sign in

1. Open the dashboard over HTTPS. If authentication is enabled, Leetha opens `/login`. Expand **Where do I get an access token?** for help.
2. Paste the complete `ltk_` token into **Access token**. It stays hidden unless you select **Show access token**. Select **Sign in** or press Enter.
3. Open [Overview](Web-Dashboard.md#overview) to check the current network. Use **Sign out** in the sidebar when finished.

![Leetha sign-in screen with an empty access token field](../images/login.png)

| Message | What to do |
| --- | --- |
| Invalid or revoked token | Check that the full token belongs to this instance. Ask your administrator for a replacement if needed. |
| Leetha is starting up | Wait a moment and try again. |
| Couldn’t reach the sign-in service | Check the dashboard URL and whether the server is available. |

### Find the initial admin token

Ask your administrator for an individual token. If you run Leetha yourself, use the same account and data directory as the server to read the initial admin token.

```bash
leetha auth show-token
```

The usual file is `~/.leetha/admin-token`. The supplied systemd service uses `/var/lib/leetha/admin-token`. Keep tokens out of screenshots, URLs and shared logs.

## Token Management

```bash
# List all tokens
leetha auth list-tokens

# Create a new token with a specific role
leetha auth create-token analyst --label "operations"

# Revoke a token
leetha auth revoke-token <token-id>
```

## Roles

| Role | Permissions |
|------|-------------|
| `admin` | Full access: settings, capture control, token management, delete alerts, **device authorization, bulk auth, baseline/learning window, inventory imports** |
| `analyst` | Read access: devices, alerts, stats. Can acknowledge alerts. Can PATCH device custom properties (owner, location, criticality, tags, notes, presence threshold). Cannot change authorization state, cannot control the learning window, cannot upload inventory files. |

### Admin-only endpoints

The following actions require the admin role.

- `PUT /api/settings`, `POST /api/settings/apply`, `POST /api/settings/reset`
- `POST /api/capture/restart`
- `POST /api/topology/share` and `DELETE /api/topology/share`
- Token management: `/api/auth/tokens`, `DELETE /api/auth/tokens/{token_id}`
- `DELETE /api/alerts/*`, `/api/trust/*`, `/api/suppressions/*`, `/api/patterns/*`
- Authorization transitions: `POST /api/devices/{mac}/approve`, `.../reject`, `.../revoke`
- Bulk authorization: `POST /api/devices/bulk/authorization`
- Baseline: `POST /api/baseline/finish`, `POST /api/baseline/restart-learning`, `POST /api/baseline/clear-attestations`, `POST /api/baseline/reset`
- Inventory imports: `POST /api/inventory/*` (e.g. DHCP lease upload)

Analyst tokens that hit an admin-only path receive HTTP 403 with `{"error": "Admin access required."}`.

Reading authorization state (`GET /api/baseline/status`, `GET /api/devices/{mac}/authorization/history`) is available to both roles.

## API Authentication

Send the header `Authorization: Bearer <token>` with API requests. Authentication errors return 401. If a valid token lacks the required role, the server returns 403.

### Browser and WebSocket sessions

The dashboard saves the token and role in browser local storage. The login response also sets a Secure, HttpOnly cookie for HTTPS requests. **Sign out** clears local storage. It does not revoke the token or remove the server-issued cookie. On a shared browser, clear site data as well. Revoke a token if it has been exposed.

For live updates, the dashboard offers `auth.<token>` and `leetha-v1` as WebSocket subprotocols on `/ws`. The server selects `leetha-v1` after validation.

### Public routes

The sign-in page, static assets, `/health`, `/api/auth/status` and `/api/auth/login` are available before sign-in. [Shared topology images](Web-Dashboard.md#topology-export-and-share-links) use a separate link key.
