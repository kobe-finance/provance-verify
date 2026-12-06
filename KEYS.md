# Provance's public signing keys

Provance signs evidence with Ed25519 keys. A verifier must use keys it obtained itself, never ones a bundle
carries. The production key set is published in three places, run by different parties, so a check need not trust
any one of them:

| Where | Run by | |
|---|---|---|
| [`keys/production.json`](keys/production.json) in this repository | GitHub (this file and its git history) | committed when a key is added or retired |
| `https://provancelabs.org/.well-known/provance/keys.json` | Provance's website (Cloudflare Pages, not the API) | the mirror `--fetch-keys` reads first |
| `https://api.provancelabs.org/v1/engine/provenance/public-key` | Provance's API | the API's own copy |

All three must give the same keys. `provance-verify --keys keys/production.json` uses this file.

## Production keys

| Key id | SHA-256 of the raw 32-byte public key | Status | Retired at |
|---|---|---|---|
| `84007615c2d88c8d` | `84007615c2d88c8d285ccf647869a43e668e4be88b4d2bbd9b98bfd2bea97855` | current | |

The key id is the first 16 hex characters of that SHA-256, so an id names exactly one key. A retired key stays
listed: it still verifies what it signed before its retirement (Provance Record spec 5.4).

## When a key changes

A new or retired key is committed here, with this table, in the same change that publishes it on the website
mirror and the API. Compare the three sources before trusting a new key; a key that appears in only one of them is
not Provance's.
