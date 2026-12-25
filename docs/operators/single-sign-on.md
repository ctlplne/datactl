# Single sign-on

datactl signs people in through OpenID Connect or SAML 2.0. This page sets up the providers, says what is stored and how to recover. Decisions are in [decision 0012](../architecture/decisions/0012-enterprise-identity.md).

**What was tested.** The OpenID Connect and SAML flows are tested against test providers written for this purpose and against Keycloak (see the end). The steps for Entra ID, Okta, Google Workspace and AD FS below come from the providers' public documentation and were **not run** against a real tenant. Menu names change; the values to enter do not.

## The model in five rules

1. A provider is added as a draft, tested with a real round trip that signs nobody in, and only then activated.
2. A person is known by the provider's issuer and subject, never by address. An existing local account is linked only by the person (signed in locally, then signing in at the provider) or by an administrator's explicit offer.
3. Groups become roles through a mapping you write. Platform roles can never come from a provider.
4. The provider's authentication counts as a second factor only for the `amr`, `acr` or SAML context values you name.
5. Once a provider is active, people of its mail domains cannot use a password, except emergency accounts.

## Common steps

1. Name an emergency account first (People, the person, Emergency access). It needs a password and an authenticator. Activation is refused without one.
2. Create the provider (`POST /api/v1/identity-providers`, or Settings, Sign-in). Give the mail domains. A platform administrator's domains are verified at once; for others a platform administrator confirms them (`POST /api/v1/platform/identity-domains/verify`).
3. Register the **redirect address** shown on the provider (`redirect_url`) at the identity provider.
4. Run the test. Read the claims that arrived, the groups, whether the provider's authentication would count as a second factor, and what a real sign-in would do.
5. Write the role mapping, look at the preview, save it.
6. Activate.

An outbound connection is made only to the hosts of the issuer, the extra origins you list and the metadata address. A provider on a private or loopback network needs a platform administrator to set `allow_private`. That is possible for the platform tenant only. Another organisation's provider has to be on a public address, and never on the server's own loopback, link-local or metadata addresses. A `client_secret_ref` leads only to the places the operator set aside: variables beginning `DATACTL_SECRET_` and files below the secret directories for the platform tenant, files in its own directory for any other organisation.

## OpenID Connect

Settings: `issuer` (exactly as the provider states it), `client_id`, and either `client_secret` (sealed in the database) or `client_secret_ref` (`env:NAME` or `file:/absolute/path`, read on the host at the moment of use), or `auth_method: private_key_jwt` (datactl creates a key; the public key is at `jwks_url`). The code flow uses PKCE, `state` and `nonce` bound to the browser. `groups_claim` names the claim that holds groups. Back-channel logout address: `backchannel_logout_url`.

### Entra ID (not run)

App registration, Web platform, redirect URI = `redirect_url`. Certificates and secrets: a client secret. Token configuration: add the groups claim (group object IDs or names). Issuer: `https://login.microsoftonline.com/<tenant id>/v2.0`. For a second factor: Entra puts `mfa` in `amr` when multifactor authentication was done; configure `amr: [mfa]`. Entra's `sub` is pairwise per application; to match people created by SCIM set `match_claim: oid` and `scim_match`.

### Okta (not run)

Applications, OIDC Web application, sign-in redirect URI = `redirect_url`, assign people or groups. Issuer: the authorization server, for example `https://example.okta.com/oauth2/default`. Add a groups claim to the ID token. Okta sets `amr` values such as `mfa`, `otp`, `hwk` when a policy asks for them.

### Google Workspace (not run)

APIs and Services, Credentials, OAuth client ID, Web application, redirect URI = `redirect_url`. Issuer: `https://accounts.google.com`. Google's ID token carries no groups and no `amr`, so roles from groups cannot come from this provider: give roles to people directly, or use the SAML application of Google Workspace with a group attribute.

### Keycloak

Client, client authentication on, valid redirect URI = `redirect_url`, back-channel logout URL = `backchannel_logout_url`. Issuer: `https://host/realms/<realm>`. Add a group membership mapper (full path off) to the ID token.

## SAML 2.0

Give the provider's metadata (`metadata_url`, or `metadata_xml` pasted) or the entity ID, sign-in address (HTTP-Redirect) and the pinned signing certificates. Our metadata is public at `sp_metadata_url`; it holds the assertion consumer service (HTTP-POST), our entity ID and a signing certificate. Requests are signed. The assertion must be signed (the assertion or the whole response). Provider-initiated sign-in is off (`allow_idp_initiated`). Encrypted assertions and single logout are not supported. Name the attributes with `email_attribute`, `name_attribute`, `groups_attribute`.

Certificate rotation: add the new certificate at the provider, then `rotate` with `what: metadata`; both certificates are accepted while the metadata lists both. Remove the old one at the provider afterwards and rotate again.

### Entra ID, Okta, AD FS (not run)

Entra: Enterprise application, SAML, identifier = our entity ID, reply URL = `redirect_url`, sign the assertion. Okta: SAML 2.0 app, single sign-on URL = `redirect_url`, audience URI = our entity ID, name ID format persistent. AD FS: relying party trust from our metadata URL, issuance rule sending the email and group claims, signature algorithm SHA-256. Use a name identifier that never changes.

### Keycloak

Client from our metadata, "Sign assertions" on, "Client signature required" on with our certificate.

## What is stored

Per provider: settings without secrets, the sealed client secret or our private key, mail domains, the identities (issuer, subject, last groups) of people who signed in, and sign-in attempts for ten minutes (state hash, nonce, sealed PKCE verifier). Identifiers of used assertions are kept until they could not be accepted any more. Test results are kept in memory for five minutes and read once. Tokens, assertions and claims are never stored or logged.

## When the provider is down

Sign-in through the provider fails, and the people of its domains cannot use a password. Emergency administrators can: name at least one before activation (the console refuses to activate without one) and never release, suspend or close the last one while the provider is active. Sign in with the password and the authenticator, disable the provider in Settings (Sign-in) or `POST /api/v1/identity-providers/{id}/disable`, and everybody has passwords again. If every administrator is locked out, run `datactl recover-admin` on the host (see the operator guide): it issues a one-hour invitation for an administrator. An invitation is accepted in an enforced domain only for an emergency account, and the use is announced like any other. If the administrator was not named an emergency account, disable the provider first (any administrator who can sign in can), or recover an administrator of another domain.

A restored installation is held: only platform administrators sign in, through the provider or a password, until one releases it. Provisioning answers 503 until then.

## If the provider is lost

Sign in with an emergency account (password and authenticator). Every other administrator is told. Disable the provider: its sessions end, its roles go, passwords work again for everybody. Fix or replace the provider, test, activate. People keep their identity when the new provider uses the same issuer and subjects; otherwise link them again.

## Errors

| Code on the sign-in page | Meaning | Next step |
|---|---|---|
| `state_invalid`, `browser_mismatch` | The sign-in is old, was used, or was not started in this browser | Start again from the sign-in page |
| `provider_error`, `code_refused` | The provider refused | Look at the provider's log |
| `issuer_mismatch`, `audience_mismatch`, `azp_mismatch` | Token or assertion is for someone else | Check issuer, client ID, entity IDs |
| `signature_invalid`, `key_unknown`, `digest_mismatch` | Not signed by a pinned key | Rotate the certificates or key set |
| `algorithm_refused` | Algorithm not on the accepted list | Set `algorithms` or change the provider |
| `token_expired`, `token_time`, `time` | Clocks differ or a response is old | Check time on both hosts |
| `not_fresh`, `second_factor_not_proven` | Step-up did not authenticate again, or no accepted factor | Check `amr`/`acr`/contexts |
| `endpoint_elsewhere`, `destination_not_allowed` | Discovery names a host that is not configured | Add the origin or fix the provider |
| `not_provisioned` | Nobody matches and just-in-time is off | Provision the person, or enable just-in-time |
| `account_exists` | A local account has this address and is not linked | Offer the link or let the person link |
| `domain_not_covered` | Address is outside the provider's verified domains | Add and verify the domain |
| `account_inactive` | The person is suspended or departed | Reopen through provisioning or invite again |
| `assertion_replayed`, `unsolicited` | Response used twice, or started at the provider | Normal after a page reload; enable provider-initiated sign-in only if needed |
| `assertion_count`, `signature_position`, `xml_forbidden`, `response_unsupported` | Response shape is refused | Provider must send one signed assertion without encryption |
| `single_sign_on_required` (API) | A password was used in an enforced domain | Sign in through the provider |

## Keycloak tests

`go test -tags connectors ./internal/identity -run Keycloak` starts `quay.io/keycloak/keycloak` (tag 26.8.4, digest `sha256:d6fa62cdbf02f731d58ecc23d26dc90d3696a7bd839d6452189ad19b454bb165`, 750,604,516 bytes unpacked) as `datactl-idp-*`, on a random loopback port, and fails when Docker is missing.
