# creddy-replicated

Creddy plugin for Replicated Vendor Portal API tokens with app/channel scoping.

## Installation

```bash
creddy plugin install replicated
```

## Configuration

```bash
creddy backend add replicated \
  --api-token "..." \
  --app-id "app_abc123"   # optional default app
```

## Scopes

| Scope | Description |
|-------|-------------|
| `replicated:*` | Full Vendor Portal access |
| `replicated:<app_id>` | Access scoped to specific app |
| `replicated:<app_id>/<channel>` | Access scoped to app and channel |
| `replicated:<app_id>:read` | Read-only access to app |

## Usage

```bash
# Get a token with full access
export REPLICATED_API_TOKEN=$(creddy get replicated)

# App-scoped token
export REPLICATED_API_TOKEN=$(creddy get replicated --scope "replicated:app_abc123")

# Channel-scoped read-only token
export REPLICATED_API_TOKEN=$(creddy get replicated --scope "replicated:app_abc123/Stable:read")

# Use with replicated CLI
replicated release ls --app app_abc123
```

## How It Works

1. Creddy creates a Service Account via the Replicated Vendor API
2. Configures RBAC policies based on the requested scope
3. Returns the service account's API token
4. On TTL expiry or revocation, deletes the service account

## Requirements

- Replicated Vendor Portal account
- API token with permissions to create service accounts

## RBAC Policies

The plugin creates service accounts with appropriate RBAC:

- `replicated:*` → No policies (inherits team default)
- `replicated:app_id` → App-level admin/read
- `replicated:app_id/channel` → App + channel-level admin/read

## License

Apache 2.0
