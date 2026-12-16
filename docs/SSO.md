# Single sign-on (OpenID Connect)

OPNManager can sign users in through one OpenID Connect identity provider (Keycloak, Microsoft Entra ID, Okta,
Google Workspace, Authentik and similar). It is **off** until an administrator enables it. SAML and LDAP are not
supported.

Roadmap item: `security.sso`. Code: `inc/sso_oidc.php`, `sso_login.php`, `sso_callback.php`, `sso_settings.php`,
migration `database/migrations/0073_sso_oidc.sql`. Tests: `tests/sso_oidc_test.php`.

## Setting it up

1. At the provider, create a confidential OpenID Connect client (authorization code flow) with the redirect URI
   `https://<your manager>/sso_callback.php`. Ask for the scopes `openid email profile`, and for a groups claim if
   you want role mapping.
2. In OPNManager, open **Settings > Single sign-on** (`sso_settings.php`, administrators only) and enter the issuer
   URL, client id and client secret. The redirect URI defaults to the manager's server URL plus `/sso_callback.php`;
   enter it explicitly if that is not the address users reach.
3. **Test the saved provider** reads the discovery document and the key set and reports what it found.
4. Tick **Enable single sign-on** and save. The sign-in page then shows a "Sign in with ..." button.

The client secret is stored encrypted (`save_secret_setting`, the master key in `.env`) and is never sent back to
the browser; leaving the field empty keeps the stored secret.

| Setting | Default | Meaning |
| --- | --- | --- |
| Enable single sign-on | off | Nothing changes until this is on. |
| Issuer URL | - | Must be `https://`. Discovery is read from `<issuer>/.well-known/openid-configuration`; its `issuer` must match exactly. |
| Provider is on a private network | off | Allows a provider on a private or loopback address. Without it such addresses are refused (SSRF protection). |
| Clock skew allowed | 60 s | Tolerance for `exp`, `iat` and `nbf`. Capped at 300 s. |
| Local password sign-in still allowed for everyone | on | When off, only administrators can sign in with a password (break-glass). |
| Link an existing account by verified e-mail address | on | First sign-in of an identity links the one account with that address, if the provider says the address is verified. |
| Create accounts automatically | off | Unknown identities get an account, with a role from the group mapping. |
| Update the role at every sign-in | off | Applies the group mapping to linked accounts each time. |
| Allowed e-mail domains | none | When set, every single sign-on needs a verified address in one of the domains. |
| Group claim / mapping | `groups` / none | Lines `group = role` (admin, technician, readonly); the most privileged match wins. |
| Role when no group maps | none | For auto-provisioning only. "None" means such an identity gets no account. |
| Second factor | local TOTP | See below. |

## How a sign-in works

1. The sign-in page's button POSTs (with its CSRF token) to `sso_login.php`. A fresh `state`, `nonce` and PKCE
   verifier (S256) are stored in the session and the browser goes to the provider.
2. The provider redirects to `sso_callback.php`. The pending sign-in is removed from the session before anything
   else, so a callback can be used once. It must come back to the same session, from the same address, within ten
   minutes, with the matching `state` (and, when the provider sends one, the matching `iss`, RFC 9207).
3. The code is exchanged at the token endpoint with the client secret (HTTP Basic, or in the body when the provider
   supports only that) and the PKCE verifier.
4. The ID token's signature is verified against the provider's current key set (RS256/384/512 or ES256/384/512;
   `none`, HMAC and RSA keys under 2048 bits are refused). Then `iss`, `aud` (and `azp` with several audiences),
   `exp`, `iat` (no older than ten minutes), `nbf` and `nonce` are checked. The token is recorded, so the same token
   is never accepted again.
5. The account: the one linked to this issuer and `sub`; otherwise the single account whose e-mail matches a
   verified address (the link is recorded on the account); otherwise a new account when auto-provisioning is on and a
   role can be determined. A deactivated account is never linked and never signed in. An account already linked to
   another identity is not re-linked.
6. The session id is regenerated and the session is created exactly like a password sign-in, or, when a local second
   factor is due, the browser goes to `verify2fa.php`.

Every outcome is in the audit log: `auth.sso.login` (success and each refusal, with the reason), `auth.sso.link`,
`auth.sso.provision`, `auth.sso.role_sync`, `auth.sso.unlink`. Failures count toward the per-address sign-in lockout.

## Second factor: the decision

By default **single sign-on replaces the password, not the second factor.** An account that has local TOTP must
still enter its code after the provider signs it in, and `require_mfa_for_admins` still sends an administrator
without TOTP to enrol. Reason: OPNManager cannot see how the provider authenticated the user, and an installation
that required two factors before enabling single sign-on should not silently drop to one.

An administrator can choose **Accept the provider's multi-factor sign-in** (`sso_oidc_mfa_mode = idp_amr`). Then,
and only when the ID token's `amr` claim contains `mfa` (RFC 8176), the provider's sign-in counts as the second
factor: no local code is asked, and the session satisfies `require_mfa_for_admins`. Without `mfa` in `amr`, local
TOTP is still required. Switching the mode back takes effect on the next request. This trusts the provider to state
`amr` truthfully; configure the provider to require multi-factor sign-in for this client.

## Break-glass

Administrators can always sign in with their local password, even with "local password sign-in" turned off, so a
broken, unreachable or misconfigured provider can never lock the installation out. Keep at least one administrator
with a strong password and TOTP. Accounts created by auto-provisioning have a random password nobody knows; an
administrator can set one on the Users page.

## Unlinking

The **Linked accounts** table on the settings page lists every linked account and removes a link. The next
sign-in of that identity is then treated as a first sign-in again.

## Limits

- One provider. No SAML, no LDAP.
- Claims are read from the ID token only (not the userinfo endpoint); providers that put groups or e-mail only in
  userinfo need to be configured to include them in the ID token.
- No front- or back-channel logout: signing out of OPNManager does not sign out of the provider, and the other way
  round. OPNManager's own idle and absolute session limits apply.
- Deactivating the account in OPNManager ends its sessions on the next request; disabling it only at the provider
  does not end a session that already exists.
- Tested against a simulated provider in CI only; not yet used with a real provider.
