# Single sign-on (OpenID Connect, LDAP, SAML)

OPNManager can sign users in through one OpenID Connect identity provider (Keycloak, Microsoft Entra ID, Okta,
Google Workspace, Authentik and similar), one LDAP / Active Directory directory, and one SAML 2.0 identity provider.
Each method is **off** until an administrator enables it (no settings row = off), and each has its own tab on
**Settings > Single sign-on** (`sso_settings.php`). LDAP and SAML are described [below](#ldap--active-directory); the
account rules, the second factor and break-glass work the same way for all three.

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

## Limits (OpenID Connect)

- One provider.
- Claims are read from the ID token only (not the userinfo endpoint); providers that put groups or e-mail only in
  userinfo need to be configured to include them in the ID token.
- No front- or back-channel logout: signing out of OPNManager does not sign out of the provider, and the other way
  round. OPNManager's own idle and absolute session limits apply.
- Deactivating the account in OPNManager ends its sessions on the next request; disabling it only at the provider
  does not end a session that already exists.
- Tested against a simulated provider in CI only; not yet used with a real provider.

# LDAP / Active Directory

Roadmap item: `security.sso_saml_ldap`. Code: `inc/sso_ldap.php`, `inc/sso_accounts.php`, `login.php`, the LDAP tab of
`sso_settings.php` (`inc/sso_settings_ldap.php`, saved by `inc/sso_settings_save.php`), migration
`database/migrations/0090_sso_saml_ldap.sql`. Tests: `tests/sso_ldap_test.php`.

**Host requirement:** the PHP ldap extension (`apt install php8.3-ldap`, then reload PHP-FPM). Without it the LDAP tab
says "LDAP support is not installed on this server", the sign-in page does not offer the directory, and nothing is
attempted.

When it is enabled, the sign-in page asks "Sign in with: *Directory* account / Local account". A directory sign-in goes
through the same lockout (per user name and address, `BruteForceProtection`), the same messages and the same local
second factor as a local password.

| Setting | Default | Meaning |
| --- | --- | --- |
| Server | - | `ldaps://host[:port]`, or `ldap://host[:port]`. |
| Use StartTLS with ldap:// | on | `ldap://` is refused unless StartTLS is on or the next box is ticked. |
| Allow unencrypted LDAP | off | The only way to send a password without TLS. Not recommended. |
| CA certificate file | system CAs | Absolute path on the server. The server certificate is **always** verified (`LDAP_OPT_X_TLS_REQUIRE_CERT = HARD`); there is no option to turn that off. |
| Bind DN / password | anonymous | The service account that searches for users. The password is stored encrypted (`sso_ldap_bind_password`, like other secrets) and never sent back to the browser. |
| User search base / filter | - / `(\|(uid={username})(sAMAccountName={username}))` | `{username}` is replaced by the user name escaped for a filter (RFC 4515: backslash, `*`, `(`, `)` and NUL; `ldap_escape(LDAP_ESCAPE_FILTER)`). |
| Unique id, e-mail, group attributes | `entryUUID`, `mail`, `memberOf` | For Active Directory use `objectGUID` (stored as hex). Without the id attribute the entry DN is the identity. |
| Timeout | 5 s | Network and search time limit. |
| Accounts and access | see below | Same meaning as for OpenID Connect. Groups may be named by DN or by the first RDN value (`CN=NOC,OU=Groups,...` or `NOC`), compared without case. |

## How a directory sign-in works

1. An empty password is refused before anything else. An LDAP simple bind with a DN and no password is an
   *unauthenticated bind* (RFC 4513 5.1.2) that many servers answer with success; accepting it would let anyone in.
2. Connect (`ldaps://`, or `ldap://` and StartTLS before any bind), protocol 3, no referrals, timeouts.
3. Service bind (or anonymous), then search the base with the filter, size limit 2. Anything but exactly one entry is
   refused (a user name that matches two entries never signs in).
4. Bind as that entry's DN with the supplied password. The password is never stored.
5. The account, as for the other methods: the account linked to this directory identity (`sso_identities`: base DN +
   unique id); otherwise the one account with the directory's e-mail address (linked now); otherwise a new account when
   auto-provisioning is on and a role can be determined from the groups. A deactivated account is never linked and
   never signed in.
6. The session, or `verify2fa.php` when the account has local TOTP. There is no "directory MFA" mode.

Audit: `auth.ldap.login` (success and every refusal with its reason), `auth.ldap.link`, `auth.ldap.provision`,
`auth.ldap.role_sync`, `auth.ldap.unlink`. **Test the saved directory** connects, binds as the service account and
searches the base.

# SAML 2.0

Roadmap item: `security.sso_saml_ldap`. Code: `inc/sso_saml.php`, `inc/sso_accounts.php`, `saml_login.php`,
`saml_acs.php`, `saml_metadata.php`, `assets/js/saml_relay.js`, the SAML tab of `sso_settings.php`
(`inc/sso_settings_saml.php`). Tests: `tests/sso_saml_test.php`. Library: `onelogin/php-saml` 4.x with
`robrichards/xmlseclibs` (Composer). OPNManager does not verify XML signatures itself.

## Setting it up

1. The SAML tab shows this service provider's **entity ID** (default `<server URL>/saml_metadata.php`) and **ACS URL**
   (`<server URL>/saml_acs.php`, HTTP-POST binding), and links the SP metadata (`saml_metadata.php`, served while SAML
   is enabled or to an administrator). Register them at the IdP. Ask for a persistent or e-mail NameID, an e-mail
   attribute and, for role mapping, a groups attribute; have the IdP sign the assertion with RSA-SHA256.
2. Paste the IdP metadata XML (it fills the IdP entity ID, the HTTP-Redirect sign-in URL and the signing
   certificates), or enter them by hand. Several certificates can be listed for a rollover; each must be RSA of at
   least 2048 bits.
3. Map attributes (`email`, `groups` by default) and groups to roles, then enable.

## How a SAML sign-in works

1. The sign-in page's button POSTs (CSRF token) to `saml_login.php`. An AuthnRequest is made; its ID, the time and the
   address are kept in the session (one pending sign-in, ten minutes) and the browser goes to the IdP (HTTP-Redirect).
2. The IdP posts the response to `saml_acs.php`. **CSRF exemption, narrow and reasoned:** that POST is cross-site, so
   it cannot carry a CSRF token and, with the session cookie on `SameSite=Lax`, not the session either. The first
   request therefore starts no session, reads no database and changes nothing: it only answers a page that posts the
   same `SAMLResponse` back to `saml_acs.php` (by `assets/js/saml_relay.js`, or the Continue button without
   JavaScript). That same-site POST carries the session. A response is then accepted only when its `InResponseTo` is
   the ID of the AuthnRequest this session started, so a response forged, replayed or posted into another person's
   browser cannot sign anyone in (no login CSRF). `RelayState` is ignored (no open redirect).
3. Before php-saml sees it, the response is size-capped (256 KiB), strictly base64-decoded, parsed without a DTD, and
   refused when it is not one SAML `Response` with exactly one `Assertion`, is encrypted (no SP key is held), uses
   SHA-1, or has a `KeyInfo` holding anything but `KeyName` and a configured certificate (see the advisory below).
4. php-saml, strict mode, with: signed assertions required (not configurable), a signed Response as well if chosen,
   one assertion and XML-signature-wrapping-safe reference checks, schema validation, `Destination` equal to the ACS URL
   (required, compared exactly; the URL php-saml compares with is pinned to the configured ACS URL, so the Host header
   cannot choose it), `Audience` equal to the SP entity ID (an assertion with no `AudienceRestriction` is refused),
   `Issuer`, `NotBefore`/`NotOnOrAfter` (180 s drift), a bearer `SubjectConfirmation` for our ACS URL, Status Success and
   `InResponseTo` equal to the pending request. Unsolicited (IdP-initiated) responses are refused.
5. Replay: the Response ID and Assertion ID are recorded (`sso_saml_replay`) until the assertion expires; a response is
   accepted once. A transient NameID is refused (it cannot identify the person again).
6. The account and the session as for the other methods (`sso_identities`: IdP entity ID + NameID).

Second factor: local TOTP is still required by default. With **Accept the IdP's multi-factor sign-in**
(`sso_saml_mfa_mode = idp_authn_context`), and only when the assertion's `AuthnContextClassRef` is one of the listed
values (for example `http://schemas.microsoft.com/claims/multipleauthn`), the IdP's sign-in counts as the second
factor and satisfies `require_mfa_for_admins` for that session, while the mode stays on.

Audit: `auth.saml.login`, `auth.saml.link`, `auth.saml.provision`, `auth.saml.role_sync`, `auth.saml.unlink`. Failures
count toward a per-address lockout, as for OpenID Connect.

## xmlseclibs advisory GHSA-c6f7-963g-57x7

`robrichards/xmlseclibs` before 5.0.3 parses an `RSAKeyValue` from a signature's `KeyInfo` with no size limit
(unauthenticated CPU exhaustion, reported 2026-12-26). The fix exists only in xmlseclibs 5.0.3, which needs PHP 8.3 and
which php-saml 4.x does not support yet; OPNManager still supports PHP 8.1. So version 4.0.2 is installed and the
advisory is a recorded exception (owner agit8or1, expires 2027-01-26; `composer.json` `audit.ignore`,
`osv-scanner.toml`, the dependency review in CI, docs/CODE_ASSURANCE.md). It is not reachable: before php-saml runs,
`sso_saml_keyinfo_error()` refuses any response whose `KeyInfo` holds anything but a `KeyName` or `X509Data` whose
certificates are the configured ones, so the only key material xmlseclibs ever parses is the administrator's.
`tests/sso_saml_test.php` sends a 1 Mbit `RSAKeyValue`, and fails once the exception has expired. Fix plan: move to
xmlseclibs 5.x as soon as php-saml supports it (or PHP 8.3 becomes the minimum).

## Break-glass and local sign-in (all methods)

Each method has **Local password sign-in still allowed for everyone** (on by default). When any enabled method has it
off, only administrators can sign in with a local password; administrators always can, so a broken directory or IdP
never locks the installation out.

## Limits (LDAP and SAML)

- One directory and one SAML IdP. No LDAP referrals, no nested-group expansion (only the entry's own group attribute
  is read; Active Directory's `memberOf` lists direct groups).
- Directory sign-in: an unknown user name is answered faster than a wrong password (no user bind happens), so timing can
  tell whether a name exists in the directory.
- SAML: SP-initiated only; no single logout; no encrypted assertions (no SP key); RSA signatures only (php-saml), no
  SHA-1; requests to the IdP are not signed.
- Group and e-mail values are trusted as the directory or the signed assertion states them. Linking by e-mail address
  trusts the directory / IdP to control that attribute; turn it off if users can edit their own address there.
- Tested against a simulated directory (transport seam) and a throwaway IdP in CI only; not yet used with a real LDAP
  server or SAML IdP. The PHP ldap extension is not installed on the maintainer's server yet.
