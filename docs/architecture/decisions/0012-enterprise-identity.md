# 0011. Enterprise identity

Status: accepted, 2026-12-25

## Decision

**Binding.** An identity provider (OpenID Connect or SAML) belongs to one tenant. It claims mail domains. A claim routes the sign-in page to the provider only when it is verified: at once when a platform administrator makes it, otherwise when a platform administrator confirms it (`POST /api/v1/platform/identity-domains/verify`). A verified domain belongs to one tenant at a time (unique index). The sign-in page asks `GET /api/v1/sso/offers?email=` and gets providers from the domain alone, so an address that nobody has gets the same answer as one that somebody has. Cross-tenant lookups are the five named functions in `tenancy.md`.

**Who a person is.** A person is known to a tenant by issuer and subject (`external_identities`), never by address. An existing account is linked only by (a) proof by the person: signed in locally with a fresh second factor, signing in at the provider (`POST /api/v1/me/identity-links`); (b) an administrator's explicit offer for one provider, which the next sign-in with the same verified address takes (seven days); (c) a person that provisioning created, matched by the provider's own identifier against the SCIM external id, if the provider has `scim_match` on. A sign-in whose address equals an existing account that is none of these is refused with `account_exists`. Provisioning never sees or changes local accounts.

**What the provider decides.** Groups map to roles by an explicit mapping (per provider for claims, one for SCIM groups). Roles with the prefix `platform_` can never come from a provider: refused by the API and by a check constraint. The roles are recomputed at every sign-in, group change and mapping change, are stored apart from the roles an administrator gave, and count in every access decision. A mapping has a preview against the people who exist, and a change that would leave no active administrator is refused.

**Second factor.** Nothing a provider says counts as a second factor unless the tenant configured which `amr`, `acr` or `AuthnContextClassRef` values count. A session then carries `mfa_at` equal to the authentication time, so the step-up window applies as usual. Step-up for such a person asks the provider again (`prompt=login`, `max_age=0`, `ForceAuthn`) and demands a fresh authentication time; a provider that ignores this does not give a second factor. Local authenticators keep working.

**Provider down.** When a provider is active and `enforce` is on, people of its domains cannot use a password, and invitations cannot be turned into password sessions. The tenant names up to five emergency accounts (password and authenticator required). A provider cannot be activated before one exists. Each use is audited and put in the inbox of every other administrator. Disabling the provider gives passwords back.

**Creation.** Just-in-time creation is off by default; when on it needs a verified address in a verified domain of the provider and no existing account with that address.

**A person the provider no longer knows.** Sign-in through OpenID Connect or SAML cannot tell us this, and a provider error must never start a departure. So sign-in simply fails. SCIM deactivation or delete is the signal: it is departure (sessions and tokens end at once, roles and groups go, the `user.departed` event starts the departure path for owned data and cases). Reactivation by provisioning reopens the account and gives back nothing; a credential can be created without that right. Disabling a provider ends its sessions and removes the roles it granted.

**Test before use.** A provider cannot be activated before a test round trip succeeded with the current settings. The test signs nobody in; the claims are shown once from memory of the receiving node and are not stored.

**Provider traffic.** All requests go through `netx` to the hosts of the provider only. Discovery cannot point to another origin. Private and loopback addresses need a platform administrator's `allow_private`. For an organisation that does not run the host, no provider address may resolve to the host itself or to a cloud's metadata address (`netx.Policy.Shield(netx.OfTheHost)`), whatever the settings say: it covers the issuer, discovery, key set, token and logout endpoints and the SAML metadata address, and is checked after name resolution, when the connection is made. Such an organisation also cannot set `allow_private`, so its provider has to be reachable on a public address.

**SAML.** Own strict implementation (see dependencies.md) of redirect-binding requests, signed, and POST-binding responses. IdP-initiated sign-in is off. Encrypted assertions, single logout and metadata signatures are not supported.

## State of a sign-in

The server keeps nothing for a visitor who has not signed in. The state, nonce, PKCE verifier, SAML request identifier, return path and the version of the provider's settings are sealed (AES-256-GCM through `internal/keys`, the secrets key of the tenant, bound to tenant and provider) into one cookie that lives ten minutes: `__Host-datactl-sso` on HTTPS, `datactl_sso` on plain loopback. The state in the address must equal the one inside. A flow that ends is recorded in `sso_seen` until its cookie would have expired, so that it works once; nothing else is stored, so a stranger who starts any number of sign-ins fills nothing and cannot lock others out. Starts are limited per address (bounded memory, oldest forgotten) and the calls to one provider are bounded in number and time.

Why `SameSite=None` is acceptable for SAML: the provider posts the response from another site, and a `Lax` cookie is not sent on a cross-site POST. The cookie holds nothing that identifies a person, is `HttpOnly` and `Secure`, is sealed and bound to one provider, is useful only together with a response that the provider signed for exactly this request identifier and audience, and is used once. The one risk of `None` is a request from another site that carries the cookie (CSRF); the only endpoint that reads it is the response endpoint, which acts only on a signed response whose `InResponseTo` is the identifier inside the cookie, so a forged request has nothing to present. OpenID Connect uses `Lax`.

No call to a provider happens inside a database transaction. A flow reads what it needs, ends the transaction, calls the provider with a timeout and a limit on concurrent calls per provider, and opens a new transaction for the result, where it checks that the provider's settings are still the ones it started with.

## Secrets

A reference (`env:`, `file:`) leads only where the operator set aside for the tenant (`secretref.Place.ForTenant`). Only `settings.manage` may name one. A stored secret does not follow a changed address: a change of issuer, extra origins, plain http, authentication method or network rule without a new secret answers 409 `credential_required`.

## Restored installations and the way back

While an installation is held (decision 0011), sign-in through a provider works only for platform administrators, provisioning answers 503 `held` and changes nothing, back-channel logout is ignored, and nothing contacts a provider in the background. A restore ends provisioning credentials and offers to link accounts, like it ends tokens. An enforced provider cannot be activated without an emergency administrator, and the last one cannot be released, suspended or closed while one is active.

## Limits

SCIM carries no message order. A replay is recognised only through `If-Match`, `Idempotency-Key`/`X-Request-Id` and the `Date` header. Without them a replayed reactivation cannot be told from a new one; the credential flag `can_reactivate=false` removes that risk.
