# Changelog

## [0.237.0](https://github.com/sergiught/auth0-mock/compare/v0.236.0...v0.237.0) (2026-12-25)


### ⚠ BREAKING CHANGES

* **authapi:** With `TOKEN_ENDPOINT_STRICT=true`, the ID token and `/userinfo` hold only what the scopes allow: no name without `profile`, no email without `email`, and no ID token at all without `openid`. A refresh can no longer add a scope that the login did not get. See the [upgrade note](https://sergiu.dev/auth0-mock/reference/upgrading/#strict-mode-follows-the-scopes).
* **matches:** Escaped characters in a stub's path are now unescaped, so a stub for `/api/v2/users/auth0%7C1` answers for `auth0|1`. Two stubs that differ only in how the path is spelled are now duplicates, and in a seed file they stop the mock from starting. See the [upgrade note](https://sergiu.dev/auth0-mock/reference/upgrading/#escaped-characters-in-a-stubs-path-are-unescaped).
* **admin0:** Permissions that you set for an audience with escaped slashes now reach its tokens. Before, the tokens had none. See the [upgrade note](https://sergiu.dev/auth0-mock/reference/upgrading/#permissions-for-an-escaped-audience-reach-the-token).
* **admin0:** The calls that set claims, claim mappings, permissions, MFA and the clock now answer `400` to text after the JSON, and `PUT /admin0/mfa-required` to an unknown field. Before, the mock ignored both. See the [upgrade note](https://sergiu.dev/auth0-mock/reference/upgrading/#text-after-the-json-in-the-other-admin-calls-is-rejected).
* **admin0:** A stub or an authorize error with text after its JSON object, for example because of a misplaced brace, now gets a `400`. Before, the mock ignored that text. See the [upgrade note](https://sergiu.dev/auth0-mock/reference/upgrading/#text-after-the-json-in-a-stub-is-rejected).
* **admin:** `GET /admin0/traffic` now answers `400` to a query parameter it does not know. Before, it ignored the parameter and returned the whole list. See the [upgrade note](https://sergiu.dev/auth0-mock/reference/upgrading/#unknown-query-parameters-on-the-traffic-list-are-rejected).
* **admin0:** A stub with a field the mock does not know, such as `"overide": true`, now gets a `400`. Before, the mock ignored the field. See the [upgrade note](https://sergiu.dev/auth0-mock/reference/upgrading/#unknown-fields-in-a-stub-are-rejected).

### Features

* **admin0:** set claims for id tokens and for one user ([#219](https://github.com/sergiught/auth0-mock/issues/219)) ([3550abb](https://github.com/sergiught/auth0-mock/commit/3550abbc18fc8d00d12a482344f7efad822490bf))
* **admin:** filter the traffic log by method, path, grant type and more ([#210](https://github.com/sergiught/auth0-mock/issues/210)) ([718f277](https://github.com/sergiught/auth0-mock/commit/718f277155c96295566993661b30a2f61d45fa34))
* **admin:** make any endpoint fail, hang or drop with /admin0/faults ([#211](https://github.com/sergiught/auth0-mock/issues/211)) ([7780724](https://github.com/sergiught/auth0-mock/commit/778072443131c7b2d2bf99b60093f755fc7f6115))
* **admin:** rotate the signing key with /admin0/signing-key/rotate ([#209](https://github.com/sergiught/auth0-mock/issues/209)) ([c2e91e3](https://github.com/sergiught/auth0-mock/commit/c2e91e352669e6d22d1e891268d5d21093e4d21e))
* **authapi:** follow the scope in strict mode ([#220](https://github.com/sergiught/auth0-mock/issues/220)) ([2b18779](https://github.com/sergiught/auth0-mock/commit/2b187799f9f0ec5da2a09508d8ed24f242cdfdfa))
* **authapi:** let login sessions and refresh tokens expire ([#222](https://github.com/sergiught/auth0-mock/issues/222)) ([5f12b0e](https://github.com/sergiught/auth0-mock/commit/5f12b0eb2388dcf3e4b3a02d83acbc65f26b14a4))
* **mgmtapi:** say when stored data answers instead of a matching stub ([#205](https://github.com/sergiught/auth0-mock/issues/205)) ([a099d11](https://github.com/sergiught/auth0-mock/commit/a099d11b5abf46556a986ef5f88ca3ce890bf493))
* **ui:** add cards for ID token claims, failing endpoints and the signing key ([#227](https://github.com/sergiught/auth0-mock/issues/227)) ([bfac429](https://github.com/sergiught/auth0-mock/commit/bfac4296ce86436c121eb142b5ae41deb50b8a89))


### Bug fixes

* **admin0:** reject text after the JSON in every admin body ([#217](https://github.com/sergiught/auth0-mock/issues/217)) ([f6b106f](https://github.com/sergiught/auth0-mock/commit/f6b106fbde32555a6d43ee0f27552b1379c61721))
* **admin0:** reject text after the JSON object in stubs and authorize errors ([#212](https://github.com/sergiught/auth0-mock/issues/212)) ([60b20f8](https://github.com/sergiught/auth0-mock/commit/60b20f8f1c96fc461ae68da0a60893c9a6f40a88))
* **admin0:** reject unknown fields in a stub ([#208](https://github.com/sergiught/auth0-mock/issues/208)) ([4acd96f](https://github.com/sergiught/auth0-mock/commit/4acd96f19c2bb07cd4f4ecc6213a13dac994f658))
* **admin0:** unescape the audience in the permissions path ([#216](https://github.com/sergiught/auth0-mock/issues/216)) ([5a677c9](https://github.com/sergiught/auth0-mock/commit/5a677c9ce12e64a9d59ba96cdd9ec7ad4d55b216))
* **authapi:** list the phone and address scopes in discovery ([#226](https://github.com/sergiught/auth0-mock/issues/226)) ([51e4ae0](https://github.com/sergiught/auth0-mock/commit/51e4ae0fae0074fbf2a5eafdc79967b89873b6f4))
* **matches:** tell a slash inside an ID from the next part of the path ([#213](https://github.com/sergiught/auth0-mock/issues/213)) ([2609d8c](https://github.com/sergiught/auth0-mock/commit/2609d8c9c35da4f51d05b0e660458d5409396d06))
* **openapi:** list every admin section under admin0 in the API docs ([#214](https://github.com/sergiught/auth0-mock/issues/214)) ([917197c](https://github.com/sergiught/auth0-mock/commit/917197cc978b7b2f0106d95fb41c8ac28947b561))
* **ui:** explain the claims of a pasted id token ([#221](https://github.com/sergiught/auth0-mock/issues/221)) ([8f9bd15](https://github.com/sergiught/auth0-mock/commit/8f9bd15a7fd2ea195c7c1a9382bde782bf6f957b))


### Tests

* **features:** keep the port open until the mock serves on it ([#215](https://github.com/sergiught/auth0-mock/issues/215)) ([3c35141](https://github.com/sergiught/auth0-mock/commit/3c3514183c5b6115d1236495f09237cc2df3aee8))


### Documentation

* **readme:** start the quick start with a plain stub ([#206](https://github.com/sergiught/auth0-mock/issues/206)) ([2e9bd9b](https://github.com/sergiught/auth0-mock/commit/2e9bd9bbee53cd1b66c2b71c7476ffe5b4cd78ca))
* **upgrading:** cover text after the JSON in a stub ([#218](https://github.com/sergiught/auth0-mock/issues/218)) ([9e12750](https://github.com/sergiught/auth0-mock/commit/9e12750087756f60faa2d7f090b6df41d168184e))
* **upgrading:** use a real stub field in the misplaced brace example ([#223](https://github.com/sergiught/auth0-mock/issues/223)) ([fac6fe8](https://github.com/sergiught/auth0-mock/commit/fac6fe84438b55309882fb7b30d90cbdb8afd6f2))


### Build

* **release:** build the images with goreleaser's dockers_v2 ([#228](https://github.com/sergiught/auth0-mock/issues/228)) ([e9bbb43](https://github.com/sergiught/auth0-mock/commit/e9bbb437bc533063edfabc031a0e6e2db4fd7d82))

## [0.236.0](https://github.com/sergiught/auth0-mock/compare/v0.235.0...v0.236.0) (2026-12-24)


### ⚠ BREAKING CHANGES

* **config:** **Some working setups need a change.** The [upgrade notes](https://sergiu.dev/auth0-mock/reference/upgrading/) list every case, who it affects and what to do. The mock no longer starts when `ISSUER_URL` is something other than `auto` or a full `http://` or `https://` address, for example `localhost:8080`. With `LOGIN_PAGE=true`, the login page asks for a second factor when MFA is on, `screen_hint=signup` opens `/u/signup`, a social or company `connection` opens `/u/social`, and the login page has a "Forgot password?" link. `/authorize` now honours `max_age` and the multi-factor `acr_values`.

### Features

* **authapi:** ask for MFA on the login page when LOGIN_PAGE and MFA are both on ([#176](https://github.com/sergiught/auth0-mock/issues/176)) ([74bbb47](https://github.com/sergiught/auth0-mock/commit/74bbb47099249a2ee168b0da0d3f432f2a67e1ce))
* **authapi:** let users set up MFA on the login page ([#177](https://github.com/sergiught/auth0-mock/issues/177)) ([c585ab8](https://github.com/sergiught/auth0-mock/commit/c585ab8f961f7c63c96266e6a7dde004d0ed845e))
* **authapi:** log in through a social connection ([#186](https://github.com/sergiught/auth0-mock/issues/186)) ([20a958a](https://github.com/sergiught/auth0-mock/commit/20a958aa6bf78df3ef96b2801d4fe79d63bb098a))
* **authapi:** reset a forgotten password from the login page ([#185](https://github.com/sergiught/auth0-mock/issues/185)) ([397c8a8](https://github.com/sergiught/auth0-mock/commit/397c8a84d7f2080c1dde69b8bc307af9f23f81be))
* **authapi:** show a sign-up page for screen_hint=signup ([#182](https://github.com/sergiught/auth0-mock/issues/182)) ([7968118](https://github.com/sergiught/auth0-mock/commit/796811811d19fc575d7ac55a130dcdbefd1c2073))
* **authapi:** support max_age on /authorize ([#181](https://github.com/sergiught/auth0-mock/issues/181)) ([dfb9b69](https://github.com/sergiught/auth0-mock/commit/dfb9b6971a0b3c2e4e8da605519d1bddf4d75bc2))
* **authapi:** support step-up MFA with acr_values ([#180](https://github.com/sergiught/auth0-mock/issues/180)) ([8c149cd](https://github.com/sergiught/auth0-mock/commit/8c149cd8e4dc6dbcae975427a190c317a9487443))
* **cli:** list the settings in -h and reject unknown arguments ([#202](https://github.com/sergiught/auth0-mock/issues/202)) ([5d71282](https://github.com/sergiught/auth0-mock/commit/5d712828736b1bfd4a88239cf7adaff4c3561504))
* **docs:** revamp the docs site in the web UI's aurora style ([#161](https://github.com/sergiught/auth0-mock/issues/161)) ([ef27124](https://github.com/sergiught/auth0-mock/commit/ef271249db35e0f308b9ed900e1da322de744d03))


### Bug fixes

* **admin0:** add the per-ID expectation endpoints to the OpenAPI spec ([#173](https://github.com/sergiught/auth0-mock/issues/173)) ([ea4c2b8](https://github.com/sergiught/auth0-mock/commit/ea4c2b8f63d41b1e834da9da16d43303d219520f))
* **admin0:** document 201 for POST /admin0/expectations and repair make demo ([#172](https://github.com/sergiught/auth0-mock/issues/172)) ([68cf25f](https://github.com/sergiught/auth0-mock/commit/68cf25f8311a0162e610399b8a5290f8c53189b8))
* **config:** name the setting and the accepted values in startup errors ([#179](https://github.com/sergiught/auth0-mock/issues/179)) ([15b5357](https://github.com/sergiught/auth0-mock/commit/15b5357ae2c2d599a2b7879d2740496713520abb))
* **docs:** aurora surfaces on mobile menu and search, plain llms heading, copy-failed label ([#162](https://github.com/sergiught/auth0-mock/issues/162)) ([46ff125](https://github.com/sergiught/auth0-mock/commit/46ff1255006cae4e5bfafd0123f5508932612632))
* **events:** send :connected only once the subscriber is registered ([#163](https://github.com/sergiught/auth0-mock/issues/163)) ([5b44829](https://github.com/sergiught/auth0-mock/commit/5b448295cef4d54cfdd6effb1c403aff9e3ceeaa))
* **examples:** always verify the mock's certificate ([#198](https://github.com/sergiught/auth0-mock/issues/198)) ([b0ca4d5](https://github.com/sergiught/auth0-mock/commit/b0ca4d5970c81bc9771c3ec4c6754e0970ec5902))
* mark device logins that passed MFA, and follow every login page in the playground ([#184](https://github.com/sergiught/auth0-mock/issues/184)) ([6508e31](https://github.com/sergiught/auth0-mock/commit/6508e3198ed670afe058327b1ad8c8b4fd0bb0fd))
* **spec:** route paths whose segments contain an encoded slash ([#165](https://github.com/sergiught/auth0-mock/issues/165)) ([f96ce49](https://github.com/sergiught/auth0-mock/commit/f96ce492fc1747d35eb4d95338593cb08807c90f))


### Tests

* **authapi:** stop filling the store in the social login test ([#193](https://github.com/sergiught/auth0-mock/issues/193)) ([f2fb36e](https://github.com/sergiught/auth0-mock/commit/f2fb36e39e68f1af53cda17a84d753ae0f4fcbbb))
* expand coverage to ~97% and make cmd/api startup testable ([#164](https://github.com/sergiught/auth0-mock/issues/164)) ([146019b](https://github.com/sergiught/auth0-mock/commit/146019b0677ba59846be1401cc689522a16d5780))
* parse the API spec once per test binary ([#200](https://github.com/sergiught/auth0-mock/issues/200)) ([f293161](https://github.com/sergiught/auth0-mock/commit/f293161a625110c505481dfa5db64cd3a3d53238))


### Documentation

* add a Cypress guide ([#159](https://github.com/sergiught/auth0-mock/issues/159)) ([0ee2ba6](https://github.com/sergiught/auth0-mock/commit/0ee2ba6db99e68d4e162467eb07e15e72c42902b))
* add a guide for coding agents and split llms.txt by topic ([#203](https://github.com/sergiught/auth0-mock/issues/203)) ([19136d5](https://github.com/sergiught/auth0-mock/commit/19136d5bb37cc5c0329fc990fe194f1f0f637328))
* add a Next.js guide ([#175](https://github.com/sergiught/auth0-mock/issues/175)) ([ed65ede](https://github.com/sergiught/auth0-mock/commit/ed65ededcee19785be759f8d7ed7fb0924affd5a))
* add a Playwright guide ([#174](https://github.com/sergiught/auth0-mock/issues/174)) ([87d6da6](https://github.com/sergiught/auth0-mock/commit/87d6da6e1098d57a65e215f4afcd3de495bbc3a1))
* add upgrade notes ([#183](https://github.com/sergiught/auth0-mock/issues/183)) ([acdc161](https://github.com/sergiught/auth0-mock/commit/acdc1618b532193f1c09bf8b341fa43f266c0202))
* correct what stored data changes on the login page ([#204](https://github.com/sergiught/auth0-mock/issues/204)) ([cca982a](https://github.com/sergiught/auth0-mock/commit/cca982ade8ce1fadf2bf519ba4b862942e025893))
* drop hand-typed dependency versions that would go stale ([#171](https://github.com/sergiught/auth0-mock/issues/171)) ([c30a994](https://github.com/sergiught/auth0-mock/commit/c30a9948a1a2e28f0e6e03ed9fb3c9eb13a61855))
* refresh the docs site and split the login-flows guide ([#160](https://github.com/sergiught/auth0-mock/issues/160)) ([6e999da](https://github.com/sergiught/auth0-mock/commit/6e999da50514174c8f25e1cd5a45de1fa06a4b15))
* refresh the README for v0.235.0 ([#157](https://github.com/sergiught/auth0-mock/issues/157)) ([a758c31](https://github.com/sergiught/auth0-mock/commit/a758c31f573ce55fd7802d2436642461760168d7))

## [0.235.0](https://github.com/sergiught/auth0-mock/compare/v0.234.0...v0.235.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* **mgmtapi:** **Management API calls now need the right scope.** A token whose `scope` lacks every scope the endpoint lists gets `403 insufficient_scope` instead of reaching your stub. `client_credentials` tokens for a Management API audience (any http or https `<host>/api/v2/`) get all Management scopes by default, so plain tokens keep working, but a `client_credentials` token minted for a non-Management audience (for example `DEFAULT_AUDIENCE` set to your own API, or a token for `https://my-api/` reused on `/api/v2`) used to work and now gets 403: mint a separate token for `https://<host>/api/v2/`, or request the scopes you need. Permissions registered for the Management audience via `/admin0/permissions` or `SEED_FILE` now narrow that token's scope, so other endpoints can return 403. Tokens from other grants (password, authorization code, refresh) get no default scope, so request the scopes they need. Set `BEARER_REQUIRE_SCOPES=false` to turn the check off; tokens still carry the default `scope` claim.

### Features

* add a live traffic log of every request ([#146](https://github.com/sergiught/auth0-mock/issues/146)) ([a237f70](https://github.com/sergiught/auth0-mock/commit/a237f70de2bfce2af9872f86786231f4184295a2))
* **auth0mock:** add namespace helpers and Isolate for parallel tests ([#124](https://github.com/sergiught/auth0-mock/issues/124)) ([c72b7f8](https://github.com/sergiught/auth0-mock/commit/c72b7f848261506de73558be2b29e47589be9999))
* **authapi:** accept POST on /userinfo ([#114](https://github.com/sergiught/auth0-mock/issues/114)) ([97def25](https://github.com/sergiught/auth0-mock/commit/97def25a8fb579148edc24c56a54f61ccf81e3da))
* **authapi:** add an opt-in login page browser tests can click through ([#134](https://github.com/sergiught/auth0-mock/issues/134)) ([1cfc5de](https://github.com/sergiught/auth0-mock/commit/1cfc5deb56c056476ca4af57c578ae46c6bea3da))
* **authapi:** add org_id and org_name from the organization login parameter ([#127](https://github.com/sergiught/auth0-mock/issues/127)) ([8a0c5fc](https://github.com/sergiught/auth0-mock/commit/8a0c5fcfe4c88ae293a332f4ada92f9c9cc3d05c))
* **authapi:** add the OAuth device login flow ([#135](https://github.com/sergiught/auth0-mock/issues/135)) ([d9ae435](https://github.com/sergiught/auth0-mock/commit/d9ae4351e63b05ba3e0f522af5bc03813a784a2e))
* **authapi:** add the token-exchange grant ([#133](https://github.com/sergiught/auth0-mock/issues/133)) ([8ab6bc5](https://github.com/sergiught/auth0-mock/commit/8ab6bc5f9ba26637db0a8cbb37e322e610f9913b))
* **authapi:** add TOKEN_ENDPOINT_STRICT for auth codes and offline_access ([#121](https://github.com/sergiught/auth0-mock/issues/121)) ([d01f83f](https://github.com/sergiught/auth0-mock/commit/d01f83fbba79b089fe96ba3f438b82350eb12d60))
* **authapi:** log in stored users ([#141](https://github.com/sergiught/auth0-mock/issues/141)) ([095e18c](https://github.com/sergiught/auth0-mock/commit/095e18cbe1e771a8192aa4056b1a4e3f93c07af7))
* **authapi:** put the audience's registered permissions in the M2M token scope ([#113](https://github.com/sergiught/auth0-mock/issues/113)) ([32f6658](https://github.com/sergiught/auth0-mock/commit/32f66581c48b3cf884e9b69cff0e81b035f54430))
* **authapi:** rotate refresh tokens with reuse detection and revoke chains in strict mode ([#122](https://github.com/sergiught/auth0-mock/issues/122)) ([4a521fe](https://github.com/sergiught/auth0-mock/commit/4a521feea05d418f1673a7338001c81e546aa481))
* **matches:** add an absent list so a stub can require a field to be missing ([#119](https://github.com/sergiught/auth0-mock/issues/119)) ([fbba6dc](https://github.com/sergiught/auth0-mock/commit/fbba6dcf69ca876240212d23a9ac530801f471cf))
* **matches:** add an arrays contains mode for body matchers ([#120](https://github.com/sergiught/auth0-mock/issues/120)) ([cda1554](https://github.com/sergiught/auth0-mock/commit/cda1554b08aae2d68f57bc18dd8e32f5c1522a52))
* **matches:** let query matchers match repeated keys and lists of values ([#118](https://github.com/sergiught/auth0-mock/issues/118)) ([a779b7d](https://github.com/sergiught/auth0-mock/commit/a779b7dc0b6dcd0be88d0b2b286c24ae73b6ddc2))
* **mfa:** enroll and manage authenticators with /mfa/associate and /mfa/authenticators ([#126](https://github.com/sergiught/auth0-mock/issues/126)) ([34e7d52](https://github.com/sergiught/auth0-mock/commit/34e7d5272079fa41466212e496d095e9cdb2b90a))
* **mfa:** per-user MFA config, strict factor checks and /mfa/challenge ([#125](https://github.com/sergiught/auth0-mock/issues/125)) ([e070e60](https://github.com/sergiught/auth0-mock/commit/e070e60a42f0daa826aff71c2ec808cb123f5cef))
* **mgmtapi:** reject Management API calls whose token lacks the required scope ([#115](https://github.com/sergiught/auth0-mock/issues/115)) ([97f24ef](https://github.com/sergiught/auth0-mock/commit/97f24efd36422bdff93d38d90ace0cc82185df5e))
* **mgmtstore:** add an opt-in stored Management API ([#137](https://github.com/sergiught/auth0-mock/issues/137)) ([d5c5847](https://github.com/sergiught/auth0-mock/commit/d5c5847a01dfc61298026304cbe319b1998d863b))
* **mgmtstore:** search, filter, sort and look up stored data ([#140](https://github.com/sergiught/auth0-mock/issues/140)) ([6d00fab](https://github.com/sergiught/auth0-mock/commit/6d00fab65fc50e543c727a6bc345691ac77ae0b7))
* **mgmtstore:** store feature flags, segments, experiments and themes ([#142](https://github.com/sergiught/auth0-mock/issues/142)) ([45a18fd](https://github.com/sergiught/auth0-mock/commit/45a18fd162d10d64794fa0a34c8d97627b1095a4))
* **mgmtstore:** store main types and relations ([#139](https://github.com/sergiught/auth0-mock/issues/139)) ([ce84501](https://github.com/sergiught/auth0-mock/commit/ce8450130ce957604f7b9c059997f3d710e09321))
* **namespace:** isolate parallel tests with per-namespace state ([#123](https://github.com/sergiught/auth0-mock/issues/123)) ([a94ed59](https://github.com/sergiught/auth0-mock/commit/a94ed59a459f1aaf429a69ecd986a6940de8a7a0))
* **ui:** add the Playground tab with mock settings and a Web UI guide ([#148](https://github.com/sergiught/auth0-mock/issues/148)) ([30405b5](https://github.com/sergiught/auth0-mock/commit/30405b5589aaf2689f088edd391542e95c525eb7))
* **ui:** add the web UI shell with the Live and API reference tabs ([#147](https://github.com/sergiught/auth0-mock/issues/147)) ([f86a780](https://github.com/sergiught/auth0-mock/commit/f86a7800212a07466f2d362a2496425fcabd053c))


### Bug fixes

* **authapi:** let a wrong MFA code be retried with the same mfa_token ([#112](https://github.com/sergiught/auth0-mock/issues/112)) ([252526b](https://github.com/sergiught/auth0-mock/commit/252526bdd9760f260343ec373331964c049f7265))
* **mgmtstore:** enforce stored client secrets and refuse deleted users ([#145](https://github.com/sergiught/auth0-mock/issues/145)) ([45d723b](https://github.com/sergiught/auth0-mock/commit/45d723b1b2ef72973c33a4d128115acc92b8d6b6))
* **spec:** compile schema patterns with regexp2 in every schema check ([#153](https://github.com/sergiught/auth0-mock/issues/153)) ([8b48a65](https://github.com/sergiught/auth0-mock/commit/8b48a65cc5e35a57ecb6739e98180c94582444fc))
* **spec:** enforce lookahead patterns in request validation ([#138](https://github.com/sergiught/auth0-mock/issues/138)) ([9848904](https://github.com/sergiught/auth0-mock/commit/98489047adea6d99f2df045497682fe8d76a7fd5))
* **ui:** keep a typed client secret when a stored client id is entered ([#156](https://github.com/sergiught/auth0-mock/issues/156)) ([640cc7b](https://github.com/sergiught/auth0-mock/commit/640cc7b9776503a6c9b9e6bfcff58c23914c2fd8))
* **ui:** neutral expiry until the clock is read, tested restart detection, device-cancel toast ([#155](https://github.com/sergiught/auth0-mock/issues/155)) ([40938c2](https://github.com/sergiught/auth0-mock/commit/40938c24ea099def42f5d8f8e435cab75b6e736f))
* **ui:** web UI follow-ups — signature check, tab a11y, settings rows, claims docs ([#154](https://github.com/sergiught/auth0-mock/issues/154)) ([833e93b](https://github.com/sergiught/auth0-mock/commit/833e93b72f845ca70455470aca1f68acc66f7f5c))


### Documentation

* add a troubleshooting page ([#136](https://github.com/sergiught/auth0-mock/issues/136)) ([3e2bf5b](https://github.com/sergiught/auth0-mock/commit/3e2bf5b899fa1fad6747be7135d9d9082db5e54c))

## [0.234.0](https://github.com/sergiught/auth0-mock/compare/v0.233.0...v0.234.0) (2026-11-11)


### Features

* **authapi:** ISSUER_URL=auto derives the issuer from the request address ([#103](https://github.com/sergiught/auth0-mock/issues/103)) ([89f3efe](https://github.com/sergiught/auth0-mock/commit/89f3efe257e80fee446275ab01f667b211211b8b))
* load a seed file at startup and add GET /admin0/export ([#105](https://github.com/sergiught/auth0-mock/issues/105)) ([d76fc18](https://github.com/sergiught/auth0-mock/commit/d76fc185cbf2fece5c91c0cf2fb4321c6a843df5))
* response templating with uuid, now, path and body placeholders ([#106](https://github.com/sergiught/auth0-mock/issues/106)) ([6795960](https://github.com/sergiught/auth0-mock/commit/679596087fd61a54e75c05575df315267a551086))


### Bug fixes

* **docker:** make the TLS_CACHE_DIR and mkcert recipes work as written ([#101](https://github.com/sergiught/auth0-mock/issues/101)) ([d47025a](https://github.com/sergiught/auth0-mock/commit/d47025ad503f3e2a26259e861c36883121c601cc))


### Documentation

* add a Testcontainers and CI guide and a Go quickstart ([#104](https://github.com/sergiught/auth0-mock/issues/104)) ([b9b8c67](https://github.com/sergiught/auth0-mock/commit/b9b8c67a584ed34f88b20886d58cdfc21daf5829))
* fix image tags and the listener-disable note ([#98](https://github.com/sergiught/auth0-mock/issues/98)) ([a2d702e](https://github.com/sergiught/auth0-mock/commit/a2d702e16221e99e615176f893deb34eed7cd3d1))
* move the docs to a Starlight site on GitHub Pages ([#102](https://github.com/sergiught/auth0-mock/issues/102)) ([b4daebb](https://github.com/sergiught/auth0-mock/commit/b4daebb4e01dfc78dbb87b01dc1a5790aa697d61))
* Node, Python and curl quickstarts with examples run in CI ([#100](https://github.com/sergiught/auth0-mock/issues/100)) ([f6e6e2b](https://github.com/sergiught/auth0-mock/commit/f6e6e2be477130eb7cbd100ce23f9cf03c95b4dd))

## [0.233.0](https://github.com/sergiught/auth0-mock/compare/v0.232.0...v0.233.0) (2026-10-27)


### ⚠️ Upgrade notes

* **Docker needs `-e ADMIN_ALLOW_REMOTE=true`.** The mock now refuses to start on an address other machines can reach, because `/admin0` is unauthenticated and can mint tokens. The images bind `0.0.0.0`, so add `-e ADMIN_ALLOW_REMOTE=true` to `docker run`, or `ADMIN_ALLOW_REMOTE: "true"` to a compose service. Without it the container exits at startup with an error that names the fix. ([#96](https://github.com/sergiught/auth0-mock/issues/96))
* **Tokens expire exactly at `exp`.** The 60-second verification grace is gone. Set `TOKEN_LEEWAY=60s` to get it back. ([#96](https://github.com/sergiught/auth0-mock/issues/96))
* **Event and stream ids need 22 characters** after `evt_` / `est_` (was 16), as in Auth0's current schema. `auth0mock.NewEventID()` and `NewStreamID()` already produce the new length. ([#97](https://github.com/sergiught/auth0-mock/issues/97))
* **`GET` and `DELETE /api/v2/users/{id}/federated-connections-tokensets` are gone**, because Auth0 no longer lists them. Request bodies are validated against Auth0's current schemas, which add stricter id patterns. ([#97](https://github.com/sergiught/auth0-mock/issues/97))


### Features

* answer CORS on every route, with an optional CORS_ALLOWED_ORIGINS allow-list ([#88](https://github.com/sergiught/auth0-mock/issues/88)) ([4c6363e](https://github.com/sergiught/auth0-mock/commit/4c6363e9133395212cdfa7f594b84bb4b624af23))
* **authapi:** accept Auth0's passwordless OTP grant on /oauth/token ([#92](https://github.com/sergiught/auth0-mock/issues/92)) ([3384951](https://github.com/sergiught/auth0-mock/commit/3384951d1da44d7160022dba867ff3db3a6dcb0b))
* **authapi:** accept client_secret_basic and a case-insensitive Bearer scheme ([#85](https://github.com/sergiught/auth0-mock/issues/85)) ([adce1e7](https://github.com/sergiught/auth0-mock/commit/adce1e7a180904d816e8d2674f31c15a7d3fa957))
* **authapi:** add OIDC logout at /oidc/logout and advertise it in discovery ([#91](https://github.com/sergiught/auth0-mock/issues/91)) ([e5d41b1](https://github.com/sergiught/auth0-mock/commit/e5d41b17eaf4c15d2190c720aea903cc07dcdb2b))
* **authapi:** advertise every served grant, claim and auth method in discovery ([#93](https://github.com/sergiught/auth0-mock/issues/93)) ([33cf221](https://github.com/sergiught/auth0-mock/commit/33cf22112d0c5937ba2aafd4093ae7db0a7f1eae))
* **authapi:** echo the /authorize nonce and add auth_time/azp to id_tokens ([#86](https://github.com/sergiught/auth0-mock/issues/86)) ([eb119a9](https://github.com/sergiught/auth0-mock/commit/eb119a9c38a8c293c15517a4fd9c71a43a976022))
* **authapi:** keep a stable user across login, userinfo and refresh ([#87](https://github.com/sergiught/auth0-mock/issues/87)) ([8925358](https://github.com/sergiught/auth0-mock/commit/8925358506aeae624d5952303711946e1651202a))
* **authapi:** real implicit and hybrid flows on /authorize, with opaque tokens when there is no audience ([#94](https://github.com/sergiught/auth0-mock/issues/94)) ([9965957](https://github.com/sergiught/auth0-mock/commit/996595706f7b6e469b9f88371cd7ca3c710c7924))
* **authapi:** send /authorize errors to redirect_uri per response_mode, with test-controlled error rules ([#90](https://github.com/sergiught/auth0-mock/issues/90)) ([0faa9e7](https://github.com/sergiught/auth0-mock/commit/0faa9e723848ecb419d3cbb59fed850b30e7fcaf))
* **authapi:** silent login with prompt=none and web_message, backed by a mock session cookie ([#95](https://github.com/sergiught/auth0-mock/issues/95)) ([465b76d](https://github.com/sergiught/auth0-mock/commit/465b76d510bba4c6132caab985ac3b90f591c72f))
* **events:** allow error stubs on GET /api/v2/events ([#83](https://github.com/sergiught/auth0-mock/issues/83)) ([d79cad9](https://github.com/sergiught/auth0-mock/commit/d79cad9325a895c286295f0c59b6279f0581b216))
* **expectations:** answer successive calls in order with an optional then list ([#89](https://github.com/sergiught/auth0-mock/issues/89)) ([657ae92](https://github.com/sergiught/auth0-mock/commit/657ae9200b4de803c29889f4f3946893414d860a))
* **journal:** record Management API calls and explain near misses ([#84](https://github.com/sergiught/auth0-mock/issues/84)) ([528b2e8](https://github.com/sergiught/auth0-mock/commit/528b2e894109a2aab84082d36fec90c6738bfa73))
* **mgmtapi:** refresh the Auth0 Management API skeleton to the current spec ([#97](https://github.com/sergiught/auth0-mock/issues/97)) ([d5466d2](https://github.com/sergiught/auth0-mock/commit/d5466d2893db5697fce092b4086235721ecc4dc4))
* refuse non-loopback listeners without ADMIN_ALLOW_REMOTE and make token leeway configurable ([#96](https://github.com/sergiught/auth0-mock/issues/96)) ([b942468](https://github.com/sergiught/auth0-mock/commit/b94246836c09681c91d131350c8a1f04abe0c858))


### Bug fixes

* **release:** sign checksums as a Sigstore bundle for cosign v3 ([#77](https://github.com/sergiught/auth0-mock/issues/77)) ([271c441](https://github.com/sergiught/auth0-mock/commit/271c441eee451f60c0c8de7fed8ae035f7ceddb4))

## [0.232.0](https://github.com/sergiught/auth0-mock/compare/v0.231.0...v0.232.0) (2026-08-26)


### Features

* **events:** add POST /admin0/events/expire to age out replay cursors ([#71](https://github.com/sergiught/auth0-mock/issues/71)) ([a4f32e8](https://github.com/sergiught/auth0-mock/commit/a4f32e8c36f7afd55b69e7bac5f79c126d238a25))


### Bug fixes

* **events:** reject query shapes that silently do the wrong thing ([#75](https://github.com/sergiught/auth0-mock/issues/75)) ([2e75b09](https://github.com/sergiught/auth0-mock/commit/2e75b090f1e580c41c468467acf08983df2a74e2))
* **events:** stop from_timestamp skipping the oldest buffered event ([#76](https://github.com/sergiught/auth0-mock/issues/76)) ([6445a7b](https://github.com/sergiught/auth0-mock/commit/6445a7b29eb4f8f79c7f8619c4b19ee1019c2b01))

## [0.231.0](https://github.com/sergiught/auth0-mock/compare/v0.230.0...v0.231.0) (2026-07-06)


### Features

* **token:** project allowlisted request parameters into minted claims ([#51](https://github.com/sergiught/auth0-mock/issues/51)) ([9ef0669](https://github.com/sergiught/auth0-mock/commit/9ef0669d2d17f7b8526c7e168ebd4ad3a33000ea))

## [0.230.0](https://github.com/sergiught/auth0-mock/compare/v0.229.0...v0.230.0) (2026-06-25)


### Features

* **events:** faithful Auth0 event stream — offset cursor + error control frames ([#43](https://github.com/sergiught/auth0-mock/issues/43)) ([76c2e79](https://github.com/sergiught/auth0-mock/commit/76c2e79b57c707de9089eccb15c7972a49215c56))
* **events:** offset-only progress markers reach every subscriber ([#46](https://github.com/sergiught/auth0-mock/issues/46)) ([0e0bc26](https://github.com/sergiught/auth0-mock/commit/0e0bc268ac5f4e5c941e041c5dd0407d99e32576))
* **events:** send :connected and retry hints on SSE connect ([#47](https://github.com/sergiught/auth0-mock/issues/47)) ([3823926](https://github.com/sergiught/auth0-mock/commit/3823926d817a7b86a49bf5a100679f0483ae0c0a))


### Performance

* trim hot-path allocations and modernize stdlib idioms ([#37](https://github.com/sergiught/auth0-mock/issues/37)) ([6c43061](https://github.com/sergiught/auth0-mock/commit/6c43061229f94047786d047124609085f40ded0d))


### Refactors

* adopt t.Context() in tests and apply modernize fixes ([#49](https://github.com/sergiught/auth0-mock/issues/49)) ([43ba52f](https://github.com/sergiught/auth0-mock/commit/43ba52fbff72ceeca6bb0e641c16b99626166b4d))

## [0.229.0](https://github.com/sergiught/auth0-mock/compare/v0.228.4...v0.229.0) (2026-05-27)


### Features

* **events:** expose active/total SSE subscriber counts via /admin0 ([#34](https://github.com/sergiught/auth0-mock/issues/34)) ([a6a10d7](https://github.com/sergiught/auth0-mock/commit/a6a10d702ea0964fa1aecd99f5d63633a103db7f))

## [0.228.4](https://github.com/sergiught/auth0-mock/compare/v0.228.3...v0.228.4) (2026-05-25)


### Bug fixes

* **examples:** bump x/crypto to v0.52.0 to clear Scorecard vulns ([#32](https://github.com/sergiught/auth0-mock/issues/32)) ([a5ee029](https://github.com/sergiught/auth0-mock/commit/a5ee029d76f2184b3c56ed1117dfac8fa3363675))

## [0.228.3](https://github.com/sergiught/auth0-mock/compare/v0.228.2...v0.228.3) (2026-05-24)


### Tests

* fill coverage gaps and exclude the godog harness from coverage ([#31](https://github.com/sergiught/auth0-mock/issues/31)) ([f519dcf](https://github.com/sergiught/auth0-mock/commit/f519dcfa30fe9262a1806d5fb8d99547c1f61ebf))


### Documentation

* **readme:** add OpenSSF Best Practices passing badge ([#29](https://github.com/sergiught/auth0-mock/issues/29)) ([9317167](https://github.com/sergiught/auth0-mock/commit/9317167cd68d94a618716e758614928f78694a26))

## [0.228.2](https://github.com/sergiught/auth0-mock/compare/v0.228.1...v0.228.2) (2026-05-24)


### Tests

* **fuzz:** add fuzz targets and fix a DoS they surfaced ([#27](https://github.com/sergiught/auth0-mock/issues/27)) ([d0c4348](https://github.com/sergiught/auth0-mock/commit/d0c4348815a2ef4e2fcbb14d78b0235c16070329))

## [0.228.1](https://github.com/sergiught/auth0-mock/compare/v0.228.0...v0.228.1) (2026-05-24)


### Bug fixes

* **deps:** bump golang.org/x/sys to v0.45.0 ([#24](https://github.com/sergiught/auth0-mock/issues/24)) ([ae61ec9](https://github.com/sergiught/auth0-mock/commit/ae61ec92bc6d4c357583ae955c1dcfefc7fc1629))

## [0.228.0](https://github.com/sergiught/auth0-mock/compare/v0.227.0...v0.228.0) (2026-05-19)


### Features

* **events:** real SSE for GET /api/v2/events ([#16](https://github.com/sergiught/auth0-mock/issues/16)) ([7ec8365](https://github.com/sergiught/auth0-mock/commit/7ec83650f37fb04660924fecf9e64ba2fc3b1057))

## [0.227.0](https://github.com/sergiught/auth0-mock/compare/v0.226.0...v0.227.0) (2026-05-17)


### Features

* runtime clock control for deterministic token-expiry tests ([#12](https://github.com/sergiught/auth0-mock/issues/12)) ([baa78e6](https://github.com/sergiught/auth0-mock/commit/baa78e6a6c0427f23cd0bb2425af75663a1d7f9b))

## [0.226.0](https://github.com/sergiught/auth0-mock/compare/v0.225.0...v0.226.0) (2026-05-17)


### Features

* **sdk:** pkg/auth0mock — typed Go client for the auth0-mock control plane ([#10](https://github.com/sergiught/auth0-mock/issues/10)) ([93084c8](https://github.com/sergiught/auth0-mock/commit/93084c85910854b55de480a196c298f3114c172f))
* **server:** per-expectation IDs, hit counters, header matching, per-stub endpoints ([#9](https://github.com/sergiught/auth0-mock/issues/9)) ([2c6f725](https://github.com/sergiught/auth0-mock/commit/2c6f725aec5cc5fb99cebda20857d73f8a37dd71))

## 0.225.0 (2026-05-16)


### Features

* **admin0:** /admin0/reset and /admin0/matches ([83f0408](https://github.com/sergiught/auth0-mock/commit/83f0408fb651dc8d995dc40fa3ada5cc593dfb89))
* **admin0:** nested request+response expectation payload ([b739361](https://github.com/sergiught/auth0-mock/commit/b739361e179bf3d4fa725d461fc917439b8bfb4d))
* **api:** embed Auth0 Management API OpenAPI 3.1 spec ([dfd8691](https://github.com/sergiught/auth0-mock/commit/dfd86911aebfd13af419a803f6b1e86e7cbcbd89))
* **authapi,admin0:** MFA challenge flow with canned factors ([e91a3af](https://github.com/sergiught/auth0-mock/commit/e91a3afbc900a2f35d5aab63cc985303f2edae78))
* **authapi,admin0:** runtime custom claims + per-audience permissions ([27acc83](https://github.com/sergiught/auth0-mock/commit/27acc833cf97c8986ac545b7f359426c7aa29f66))
* **authapi:** /.well-known/openid-configuration ([a900489](https://github.com/sergiught/auth0-mock/commit/a9004894e538899c3fe278c14d35d16673a7fa27))
* **authapi:** /authorize, /userinfo, /v2/logout, /oauth/revoke ([b55de0f](https://github.com/sergiught/auth0-mock/commit/b55de0f02edba444ac6ec23b6d25fb5fdc3da10d))
* **authapi:** /dbconnections/signup and /dbconnections/change_password ([b6241fd](https://github.com/sergiught/auth0-mock/commit/b6241fd2376c5cf69275a8ea07603ba6d12b0d43))
* **authapi:** /oauth/token for all four grant types ([dd59fbb](https://github.com/sergiught/auth0-mock/commit/dd59fbb210dbcce3243fbe4c00cd283d692370b4))
* **authapi:** enforce PKCE on authorization_code grant ([7278a4b](https://github.com/sergiught/auth0-mock/commit/7278a4b5c8e2785daa8be266100295759217cd5f))
* **authapi:** mount skeleton + request/response types ([3b267b1](https://github.com/sergiught/auth0-mock/commit/3b267b19220818c19ca8893500214c30c9502f6a))
* **authapi:** password-realm grant for Auth0 Native SDKs ([06e3a76](https://github.com/sergiught/auth0-mock/commit/06e3a76088793c5df457a27f4b7229ae5802da01))
* **authapi:** passwordless start + verify (fixed OTP 000000) ([62201e7](https://github.com/sergiught/auth0-mock/commit/62201e71ed34acb74a9d3ac2643554545e284a29))
* **bearer:** bearer-token middleware over jwks ([3e2d532](https://github.com/sergiught/auth0-mock/commit/3e2d532c7215d233dcf97e5034f16ebd34369cff))
* cmd/api entrypoint wires config, logger, store, server ([6d8587b](https://github.com/sergiught/auth0-mock/commit/6d8587bf4f2163dae1613fc6fcdc559e3eb54db4))
* **config:** default HTTP/HTTPS bind to 127.0.0.1 ([fb03f63](https://github.com/sergiught/auth0-mock/commit/fb03f63d2e0b9ee881e1d7a7f7c4625d8521c069))
* **config:** load runtime settings from env ([b59ee27](https://github.com/sergiught/auth0-mock/commit/b59ee27c92b3a3419e53b0a2c856aff1ef9cc355))
* **docs:** add custom header bar to the API reference page ([1ff68bc](https://github.com/sergiught/auth0-mock/commit/1ff68bc6236d1f063576db581eddbd489cb76d6a))
* **docs:** apply the custom Scalar theming layer ([c0de09f](https://github.com/sergiught/auth0-mock/commit/c0de09f97ec9e1df1dac6f32a14c4de59d16add3))
* **docs:** drive light/dark from the header toggle ([a2e8415](https://github.com/sergiught/auth0-mock/commit/a2e84158c3bdff2509f6a7675821fbb5c73a1bea))
* **docs:** self-host Geist fonts and serve the docs stylesheet ([b8659ea](https://github.com/sergiught/auth0-mock/commit/b8659ea9894179831337b619538c8f44bae31f57))
* **examples:** drive the consumer demo with the real go-auth0 SDK ([82b656b](https://github.com/sergiught/auth0-mock/commit/82b656b392fdda1e33cd0af89e7db7543a01496d))
* **examples:** validate TLS in the consumer demo and polish the walkthrough ([cdf3eb3](https://github.com/sergiught/auth0-mock/commit/cdf3eb3cc26e602ed0c6c266bdb52ea1b8b4193e))
* **expectations:** add centralized /admin0/expectations endpoints ([1b80636](https://github.com/sergiught/auth0-mock/commit/1b806367bde84d1abb3c67929d4f189338aa5499))
* **expectations:** add matches.KindOf and spec.Validator.Resolve ([b09eaad](https://github.com/sergiught/auth0-mock/commit/b09eaadb73e9f81cb51f447e134a2714bf3ffabb))
* **expectations:** describe /admin0/expectations in the merged spec ([9895812](https://github.com/sergiught/auth0-mock/commit/98958127745b370e17f0db5b4e1afba0b3135ee4))
* **httperr:** JSON error writer for mgmt + auth shapes ([60a6ce3](https://github.com/sergiught/auth0-mock/commit/60a6ce3b48bc2aef0588fc267ab9d1e992efc87f))
* **install:** add install.sh — curl|bash with version pinning + sha256 verify ([5960158](https://github.com/sergiught/auth0-mock/commit/5960158ed7cc8b802a401194122157dc66e885b6))
* **jwks:** mint and verify RS256 tokens ([531638e](https://github.com/sergiught/auth0-mock/commit/531638edb32ff009d3ba297cfe41c936eb15b9cb))
* **jwks:** publish JWKS JSON document ([3faba6e](https://github.com/sergiught/auth0-mock/commit/3faba6eb28c25e8bc37d12b46a32b0658954ccbb))
* **jwks:** RS256 KeySet with generate-or-load ([499941f](https://github.com/sergiught/auth0-mock/commit/499941fdae0191931a5e9a5d296dc9edaff2f807))
* **logger:** construct zerolog logger per environment ([1d900ec](https://github.com/sergiught/auth0-mock/commit/1d900ec98eece3e3977576043d924c2271b5160b))
* **logger:** full-word level labels, compact timestamp, single eye-catching glyph on warn/error ([3e37f3d](https://github.com/sergiught/auth0-mock/commit/3e37f3d9f3279b20481412d6a4cc5a9e7a5014f5))
* **matches:** add List, ResetEndpoint, ResetAll ([e814a6c](https://github.com/sergiught/auth0-mock/commit/e814a6c7c2235fc64dd84c285888f81eaf5038ce))
* **matches:** define Match and Kind types ([d9edc85](https://github.com/sergiught/auth0-mock/commit/d9edc859a5ce37f690e25b69117e5d94d67af082))
* **matches:** in-memory store with Put and Find ([3417d7a](https://github.com/sergiught/auth0-mock/commit/3417d7a8218df69eeb6c530a15a61acac522c8db))
* **mgmtapi:** generic handler validates, finds match, writes ([0786c32](https://github.com/sergiught/auth0-mock/commit/0786c328625e45c5ff6551269c28479c41ba06de))
* **mgmtapi:** match expectations on the incoming request ([9b7bd6f](https://github.com/sergiught/auth0-mock/commit/9b7bd6f795118169318d677fd3ef219b24866ca3))
* **mgmtapi:** match handler validates and stores registrations ([d620e05](https://github.com/sergiught/auth0-mock/commit/d620e0537cbfdc9edbca71f77d6b065267fedd86))
* **mgmtapi:** Mount registers original + match + reset routes ([43ff545](https://github.com/sergiught/auth0-mock/commit/43ff54542a74f37bdcef2199f032bd8888801e07))
* **mgmtapi:** OpenAPI↔httprouter path translation ([e7685da](https://github.com/sergiught/auth0-mock/commit/e7685dae47d13531a0211f66d4442c7b502a7842))
* **mgmtapi:** reset handler clears registered scope ([ee710bb](https://github.com/sergiught/auth0-mock/commit/ee710bb49ed571c713589e928b34af5fef8ae9ad))
* **middleware+logger:** action-first log lines, filtered headers, blank-line separator, panic stack pretty-printed ([019500a](https://github.com/sergiught/auth0-mock/commit/019500a23021a703a7b0170e7920703ee0ae5ae8))
* **middleware:** DEBUG=true dumps every request + response with bearer/secret redaction ([192c15f](https://github.com/sergiught/auth0-mock/commit/192c15fa8dc2fbf67b6cd6f9f50ebc9b6e6bbf24))
* **middleware:** print request + response bodies as indented blocks (pretty JSON, no escape-soup) ([480398d](https://github.com/sergiught/auth0-mock/commit/480398d5bbde08bb29d1e6ca6b5db08703abfece))
* **middleware:** recovery, request_id, logging ([e13efa0](https://github.com/sergiught/auth0-mock/commit/e13efa021b9718df87aeffad26af9c24da272295))
* **openapi:** add shared mock-control schemas for match/reset ([f6705a2](https://github.com/sergiught/auth0-mock/commit/f6705a2647c65a79969cbaf04d8979de72eb0aac))
* **openapi:** describe admin0 control plane in fragment ([bac697b](https://github.com/sergiught/auth0-mock/commit/bac697b03a4d1358f8948af98ea2be5ce7f16274))
* **openapi:** describe auth-api endpoints in authapi fragment ([9afd08c](https://github.com/sergiught/auth0-mock/commit/9afd08cf6783f3cf5dc0b19788dfb53dde98e0a5))
* **openapi:** describe service endpoints in router fragment ([ed3c064](https://github.com/sergiught/auth0-mock/commit/ed3c06456667f3e0b8f8564bc8088f9b9691e9cd))
* **openapi:** generate and embed merged auth0-mock spec ([3e7a2ec](https://github.com/sergiught/auth0-mock/commit/3e7a2ec06c5bdc9b88ffb10c6144f3e2b7fa5c7a))
* **openapi:** group sidebar via x-tagGroups and inline siblings ([884c29d](https://github.com/sergiught/auth0-mock/commit/884c29d255347e09a32868e2ae814b080d6d1583))
* **openapi:** label match/reset siblings with the parent's Auth0 summary ([68c7bf0](https://github.com/sergiught/auth0-mock/commit/68c7bf0e81daeb2caf159aaf5009d7323c903f16))
* **openapi:** merge fragments with conflict detection ([f1fe22f](https://github.com/sergiught/auth0-mock/commit/f1fe22f0da31eae2d252e861700420ce8c390c79))
* **openapi:** preload bearer + follow OS theme on /docs ([a5829aa](https://github.com/sergiught/auth0-mock/commit/a5829aa6982fe7b11d65fd8f7a48f4dff3cb28e3))
* **openapi:** rebrand merged spec info as auth0-mock ([d0ff4f5](https://github.com/sergiught/auth0-mock/commit/d0ff4f58063412504e78b57d3d72dd2c18124609))
* **openapi:** serve merged spec at /openapi.json and /openapi.yaml ([30b777b](https://github.com/sergiught/auth0-mock/commit/30b777ba5a737e7b0215833b775c57dd2a7b6883))
* **openapi:** serve scalar-rendered API reference at /docs ([523559f](https://github.com/sergiught/auth0-mock/commit/523559f274ab755bd1c60f8bd292e188c9bfa3e0))
* **openapi:** split surface tags so docs sidebar nesting is meaningful ([2d9313d](https://github.com/sergiught/auth0-mock/commit/2d9313d18da7789d5767c512a11762708f956580))
* **openapi:** synthesise per-operation match and reset siblings ([4a1496d](https://github.com/sergiught/auth0-mock/commit/4a1496da0f0a6b396398314f29be7559a9851fe4))
* **openapi:** vendor a stripped Auth0 API skeleton, not the full spec ([eced22a](https://github.com/sergiught/auth0-mock/commit/eced22a46c0cb2160f6e6b2998d9b5061cb77de7))
* **ops:** add /readyz, multi-Go CI matrix, godog junit report, move vuln to pre-push ([1d9f335](https://github.com/sergiught/auth0-mock/commit/1d9f335726a629b5ab445991e3d9af1e8d9f0176))
* **router:** add /healthz liveness endpoint ([022d8aa](https://github.com/sergiught/auth0-mock/commit/022d8aa6aeda9625f01b6397fd3355b10f8a5416))
* **router:** wire admin0 and middleware chain ([9c289ca](https://github.com/sergiught/auth0-mock/commit/9c289ca14e74cfff8ed09f6e145c45f8fa3e283d))
* **server:** harden boot — timeouts, body cap, graceful validator init ([b190b08](https://github.com/sergiught/auth0-mock/commit/b190b0867ebc97ae7b9de602c2e2ebc45e5542b7))
* **server:** HTTP server + orchestrator with graceful shutdown ([99ab0a1](https://github.com/sergiught/auth0-mock/commit/99ab0a133450bad9a7bc1654674a28ec27229a00))
* **spec:** iterator over all operations in the spec ([241ce14](https://github.com/sergiught/auth0-mock/commit/241ce14b46bcc01739ae95a662db9710648be951))
* **spec:** load and validate Auth0 OpenAPI 3.1 spec ([ea1f4b7](https://github.com/sergiught/auth0-mock/commit/ea1f4b7130937ac5f1f15c52910b05801590dd28))
* **spec:** request, response, registration validators ([3ea3578](https://github.com/sergiught/auth0-mock/commit/3ea357850df6c9737920e78ed059f5f3da98bf65))
* **spec:** validate request-matcher body and query at registration ([68d3ebc](https://github.com/sergiught/auth0-mock/commit/68d3ebc63cbb731ed6c186262b4ec48aa46d1868))
* **tlscert:** persist auto-generated cert via TLS_CACHE_DIR + mkcert docs ([13bbd53](https://github.com/sergiught/auth0-mock/commit/13bbd5351e2c545f2035a8b4c02a3c299f40adb6))
* **tlscert:** self-signed cert generator + file loader ([8d925bb](https://github.com/sergiught/auth0-mock/commit/8d925bbd83881e92a016034de56cc24d2e8fbd22))
* **version:** expose Version/Commit/Date via -ldflags + -version flag ([c293b05](https://github.com/sergiught/auth0-mock/commit/c293b05a93ed1ca0d91785de273f1cb3561f934f))
* wire Auth API into router and main ([221841e](https://github.com/sergiught/auth0-mock/commit/221841e00af6cf9b2e7ca769dd004914ae12edb5))
* wire JWKS endpoint and HTTPS server into main ([1ed04a5](https://github.com/sergiught/auth0-mock/commit/1ed04a5d2143e78b657d9904bcf7c2ebc5275d00))
* wire mgmtapi mount into router and main ([f407dd6](https://github.com/sergiught/auth0-mock/commit/f407dd60b696f0badcc90e0d216855ca3d9d5de3))


### Bug fixes

* **authapi:** /passwordless/start returns email in the email field, not the connection name ([c7b1888](https://github.com/sergiught/auth0-mock/commit/c7b18881fb740041de7f7b449f84dccbffc64b63))
* **authapi+docs:** logout default-permissive matches authorize; readyz docs match reality ([b755551](https://github.com/sergiught/auth0-mock/commit/b755551b9c5213b617fe5fb464cfc4d66aeff0d3))
* **authapi:** close dangerous-scheme + backslash bypass on /v2/logout; add allow-list to /authorize ([2c83ab7](https://github.com/sergiught/auth0-mock/commit/2c83ab73d1cdcf28050899f87d1bd9ee4dbc993e))
* **authapi:** close every multi-slash + whitespace bypass on opted-in allow-list; tidy attribution + makefile ([297460e](https://github.com/sergiught/auth0-mock/commit/297460e2a00c7816dd4b5422eb061d08cb0dfa13))
* **authapi:** close open-redirect on /v2/logout + close PKCE bypass ([9dceb17](https://github.com/sergiught/auth0-mock/commit/9dceb17faeea72b64e13eb0bdbb16d9ccbbc4af7))
* **ci:** hoist DOCKERHUB_USERNAME to job env so release.yml can register ([3c4968c](https://github.com/sergiught/auth0-mock/commit/3c4968c50c6370435195bfc9fa9f0a2f5b3b7c3a))
* **contract:** wire LOG_LEVEL, make HTTPS_ADDR=off honest, relax header-max ([ac72c34](https://github.com/sergiught/auth0-mock/commit/ac72c342d5d3e5140d8defbca8cc3bcead776062))
* **demo:** three-tier port-busy precheck (ss → lsof → nc) + surface make demo in README ([0bb73ae](https://github.com/sergiught/auth0-mock/commit/0bb73ae33758bd33dffc667db52d5aa9e8f53bfa))
* **docs:** drive the theme toggle off &lt;body&gt;, not <html> ([c7d30d3](https://github.com/sergiught/auth0-mock/commit/c7d30d3a5fee1d12c3023153be452df552dbceee))
* **expectations:** drop stale /admin0/matches test and probe URL ([190ef89](https://github.com/sergiught/auth0-mock/commit/190ef898a891f9517696af52bf2aff0ca2ade6a2))
* **expectations:** migrate consumer example, canonicalise template keys ([7861777](https://github.com/sergiught/auth0-mock/commit/7861777660fcae3d803f8fd494c3bf49cec0a977))
* fourth-pass cleanup — PKCE length, store-growth caveat, terminology, install hint ([df4ac59](https://github.com/sergiught/auth0-mock/commit/df4ac59610ae1308a905e7dcfba8ec8e961c869f))
* **genopenapi:** strip Auth0 prose from Info + Servers blocks too ([ddfad19](https://github.com/sergiught/auth0-mock/commit/ddfad1956eeb79b8e678f22f35119c4669bb8001))
* **genopenapi:** strip x-* extensions from ref wrappers, Discriminator, OAuth flows ([c5b579c](https://github.com/sergiught/auth0-mock/commit/c5b579ca62e4f95fc531295c87710f46fd9f49c2))
* **jwks:** harden verify (leeway, iat) + opt-in audience binding + drop KeySet.PrivateKey ([9eb9368](https://github.com/sergiught/auth0-mock/commit/9eb9368e9b2d27bf41d7b1c99d8fe373a467b0c7))
* **lint:** restore G115 nolint + allow-unused nolintlint so cache-stale doesn't strip suppressions ([6c953a8](https://github.com/sergiught/auth0-mock/commit/6c953a89110cd5a8c2c0f193bfdfa2f195c70ae3))
* **mgmtapi:** trim verbose kin-openapi validation errors to one actionable line ([6e81401](https://github.com/sergiught/auth0-mock/commit/6e81401e3e8e24a4d821c2fbd3d77aefe36a3172))
* **middleware,mgmtapi:** suppress dump noise and shape /api/v2 404+405 as JSON ([306c4a2](https://github.com/sergiught/auth0-mock/commit/306c4a2c9cf1ae431065366d863ef83524188564))
* **middleware:** expand noisy-header denylist to catch browser fingerprinting (Sec-*, Dnt, Priority, …) ([052281a](https://github.com/sergiught/auth0-mock/commit/052281ad12d452479b00f56964c16df830a4ca9c))
* **middleware:** preserve MaxBytesError under DEBUG; redact-before-truncate so cross-cap tokens can't leak ([e128d88](https://github.com/sergiught/auth0-mock/commit/e128d888a54de7b53000819348b014d7a414c3f1))
* **openapi:** align auth-api fragment with handler behaviour ([253f9bf](https://github.com/sergiught/auth0-mock/commit/253f9bffcd9a5967658479318f30b5cb0a9417e9))
* **openapi:** blank stub run params to silence unusedparams ([6d9ccb1](https://github.com/sergiught/auth0-mock/commit/6d9ccb1a73813a74bc079629a07b4626f366e57e))
* **openapi:** disable scalar agent so /docs doesn't upload the spec ([30415ae](https://github.com/sergiught/auth0-mock/commit/30415ae3248cfce2d195d957feef8b5a5c383d33))
* **openapi:** disable scalar navbar developer tools on /docs ([29a64df](https://github.com/sergiught/auth0-mock/commit/29a64df52e29fd6976b7f52ab97c1c6950cc659c))
* **openapi:** give match/reset siblings unique ids and summaries ([2a02e55](https://github.com/sergiught/auth0-mock/commit/2a02e55482f4023318d0ca107806c31de8bef7c0))
* **openapi:** pin and SRI-guard the scalar bundle on /docs ([2bbbc0d](https://github.com/sergiught/auth0-mock/commit/2bbbc0d2bb31d418dce4d0c458d2805d98b26acc))
* **openapi:** prefix mgmt-api paths with /api/v2 in merged doc ([1a2cac4](https://github.com/sergiught/auth0-mock/commit/1a2cac40a3fb77ac74325d072b6d0b964e7b1a70))
* **openapi:** repoint externalDocs and reload spec on regen ([901b684](https://github.com/sergiught/auth0-mock/commit/901b68404baba40a817efed79f57897589c125f4))
* **openapi:** synthesise match/reset siblings per parent method ([6e2f46e](https://github.com/sergiught/auth0-mock/commit/6e2f46e18071176569dc6e641493f5ed625877c8))
* **ops:** make demo bails on port conflict; release.yml gates dockerhub steps on creds ([d047e02](https://github.com/sergiught/auth0-mock/commit/d047e02e73ad28d704e9cfc01d3602de629169fe))
* pre-tag audit gaps — goreleaser format key, README env vars, CHANGELOG terminology ([cdeb351](https://github.com/sergiught/auth0-mock/commit/cdeb35176bd00f2e252bffa78120a9eea63b75b7))
* **release+commitlint:** unbreak goreleaser and re-arm the commit-lint hook ([dc8ebf3](https://github.com/sergiught/auth0-mock/commit/dc8ebf356a263a2df769daca3cca79019d930463))
* **release+install:** friendlier latest-release probe, revert section in changelog, full .env.example ([2e07840](https://github.com/sergiught/auth0-mock/commit/2e07840780204720ddff5dd3bf827de080892957))
* **release:** gate docker.io push on DOCKERHUB_USERNAME so GHCR-only release works ([c2f5d8b](https://github.com/sergiught/auth0-mock/commit/c2f5d8bd700cfad69931c02fed2ec978489406ed))
* **renovate:** correct timezone from Europe/Bucharest to Europe/Madrid ([e0e2352](https://github.com/sergiught/auth0-mock/commit/e0e2352e4d4d445fec8d24fbd97381025ced77ed))
* **spec:** wrap matcher schema error, fix godot lint, add tests ([82bce25](https://github.com/sergiught/auth0-mock/commit/82bce25d65b69568968aa2907bbdb763ac3b6c60))
* third-pass audit cleanup — TLS 1.3, password-realm MFA test, docs parity ([85c3d55](https://github.com/sergiught/auth0-mock/commit/85c3d5563e0979c2ea04c7b395b18bdd94d8d2c9))
* **watch+jwks:** source .env in make watch; auto-persist SIGNING_KEY_FILE on first run ([1e91279](https://github.com/sergiught/auth0-mock/commit/1e91279ac3de705babb70c94d17416e8bf43fca8))


### Refactors

* address golangci-lint baseline findings ([7d906bd](https://github.com/sergiught/auth0-mock/commit/7d906bdd7256da0eece0b9eef82887f98f0931dc))
* **admin0:** hoist KindOf, verify stored query matcher in test ([3c87253](https://github.com/sergiught/auth0-mock/commit/3c87253e793f9f198d7b2746e345be45b4e9bb2b))
* **config:** nest tlscert.Config and rename to Specification/Load ([c6b5b92](https://github.com/sergiught/auth0-mock/commit/c6b5b92914e7061b59af7a8e9940dfdd93b3d523))
* **expectations:** drop per-operation match/reset siblings ([284c26c](https://github.com/sergiught/auth0-mock/commit/284c26ccaaa5050341687d0be62086ebf973b3fe))
* **expectations:** drop sibling synthesis from the bundler ([7ed00ba](https://github.com/sergiught/auth0-mock/commit/7ed00ba841d54a1dfc4a6a16877853aaa5bd8eb8))
* log w.Write failures, fix pkce.Entry receiver, t.Parallel sweep ([ff60065](https://github.com/sergiught/auth0-mock/commit/ff60065bf2321a2d89f69fdf5211f164f6b76170))
* **matches:** add request-conditional Expectation store ([791ce5b](https://github.com/sergiught/auth0-mock/commit/791ce5b9aa434222a04bee3b04c9ebe8e93fe152))
* **matches:** harden Store — normalize empty matcher, stable sort ([1702bf2](https://github.com/sergiught/auth0-mock/commit/1702bf2e2b455508b2ca73b9dd54fc0f2bb82d4f))
* **openapi:** decompose mergeFragment and resolve lint findings ([5c30062](https://github.com/sergiught/auth0-mock/commit/5c30062c28b201531ab99e76cd89a2af92c3d525))
* **openapi:** describe match entry shape in admin0 fragment ([9463a69](https://github.com/sergiught/auth0-mock/commit/9463a69c57a6d923fde03be0b92207b123a4e338))
* **openapi:** gofmt service fragment test and validate doc ([39502d5](https://github.com/sergiught/auth0-mock/commit/39502d545cd2aa56ae807a9ad820bccb7e475e2e))
* **openapi:** improve bundler error context and scheme equality ([25ec0a8](https://github.com/sergiught/auth0-mock/commit/25ec0a83556f828c650d557c87ec5cba77174f27))
* **openapi:** thread mgmt prefix into siblings, drop dead params ([1af190e](https://github.com/sergiught/auth0-mock/commit/1af190e7fcf1a44e1c4f7d2433fb110c416b5386))
* **openapi:** tighten mock-control test and embed package doc ([abae123](https://github.com/sergiught/auth0-mock/commit/abae12311a60c856cad653719f5006815b325237))
* **openapi:** use errors.New for static stub error ([acb6ac0](https://github.com/sergiught/auth0-mock/commit/acb6ac04d5fb952db3297faf01dd656f8e6ae3fa))
* **router:** extract /docs page into an embedded HTML file ([dfd932f](https://github.com/sergiught/auth0-mock/commit/dfd932fbc3e45ce1ad868ee4c9875251f09718e3))
* switch to go-chi/chi v5 + render; handlers as ServeHTTP structs ([36d9b18](https://github.com/sergiught/auth0-mock/commit/36d9b18950712cfdd430d83b4c95e0e566170596))


### Tests

* collapse near-identical Verify/ValidateRequestMatcher tests into tables ([049b3ba](https://github.com/sergiught/auth0-mock/commit/049b3ba941e6f7f3c5997de28e385c6f19fe820a))
* **expectations:** cover DELETE error paths; document no-op semantics ([462102a](https://github.com/sergiught/auth0-mock/commit/462102af0cc0c1bf1bda541b83a78448b1951a03))
* **expectations:** migrate godog suite to /admin0/expectations ([c200401](https://github.com/sergiught/auth0-mock/commit/c200401dc04c38f0c1d01cfb730326306096fe30))
* **features:** collapse multi-line JSON path checks into one pattern step ([4e19a1c](https://github.com/sergiught/auth0-mock/commit/4e19a1ceadfd1e444b12deec8c682b123cec9e51))
* **features:** cover Mgmt API CRUD across six core resources ([035a7fa](https://github.com/sergiught/auth0-mock/commit/035a7faef40d0854ed2b56231a4359bfb3dfb493))
* **features:** cover request-conditional expectations ([8012010](https://github.com/sergiught/auth0-mock/commit/80120100aa621c4d27f2a5da3024994420a62588))
* **features:** expand godog coverage from 5 to 33 scenarios ([7a022eb](https://github.com/sergiught/auth0-mock/commit/7a022ebf443d17749c74a33ed79051d109c2f50f))
* **features:** godog runner + scenario context skeleton ([6de0f5c](https://github.com/sergiught/auth0-mock/commit/6de0f5c0f6d776473143e25b7fde198baf4693f1))
* **features:** godog scenarios for match, fallback, bearer, OIDC ([0756b33](https://github.com/sergiught/auth0-mock/commit/0756b332a46be1d5bdd18a2321a7c51ec8fee368))
* **features:** guard empty docstring, clarify helper doc comment ([6f518e3](https://github.com/sergiught/auth0-mock/commit/6f518e3ffeb094046aed5e11dbd9de796833009b))
* **features:** tighten JSON-pattern assertions, drop most PRESENCE markers ([6409f44](https://github.com/sergiught/auth0-mock/commit/6409f44ce3e0c2b05bfb302cc1320b739f135a40))
* JWT alg-confusion + none-alg + malformed, custom-claim override ([540a605](https://github.com/sergiught/auth0-mock/commit/540a605ac099c2b9f5f0220f4496a8cd5e349c55))
* lift authapi + mgmtapi unit coverage to 77.8% ([4d2533d](https://github.com/sergiught/auth0-mock/commit/4d2533d0b4f821e5e0602539bc5923ee2aa7f3df))
* **openapi:** assert runtime spec endpoints stay green ([2a34a74](https://github.com/sergiught/auth0-mock/commit/2a34a74e1081c28d62d0748b33491317662cdfab))
* testify-ify the four files still using raw t.Error/Fatal ([b61173a](https://github.com/sergiught/auth0-mock/commit/b61173a2f4fa64929c4be5177d4e58a7be51ca53))


### Documentation

* add non-affiliation disclaimer and surface /docs in README ([20a1478](https://github.com/sergiught/auth0-mock/commit/20a14783f4a21bd51fbb7f0c738e17c9e0a91fc4))
* call out macOS Go ignoring SSL_CERT_FILE in TLS sections ([dde43a0](https://github.com/sergiught/auth0-mock/commit/dde43a0c6981ed7d2a7ae534a733ce9a0a0283e9))
* **changelog:** drop Keep a Changelog claim — release-please uses its own section taxonomy ([fbd713f](https://github.com/sergiught/auth0-mock/commit/fbd713fde3a3b5bdcf6ca426cecefb1379505033))
* **changelog:** reduce to a stub; release-please takes over from v0.1.0 ([f7a41a3](https://github.com/sergiught/auth0-mock/commit/f7a41a3918aa279d180d5200959ee4b8e9de6e8f))
* **contributing:** switch test snippets to make targets + document coverage + drop CHANGELOG hand-edits ([b4da465](https://github.com/sergiught/auth0-mock/commit/b4da46585c644bafd74fe09e943d5675e6aed9af))
* convert blockquote callouts to GitHub alert syntax ([a606fa2](https://github.com/sergiught/auth0-mock/commit/a606fa2dac94ae877512b0efe6c59b18c96b2db1))
* correct strip-set rationale, lock in encoded/Unicode allowed cases, flag install.sh pre-v0.1.0 ([feb20b8](https://github.com/sergiught/auth0-mock/commit/feb20b82bea1a257fef4eda5cd32b3c697e45503))
* document new lint, security, and commit-shape tooling ([2be72a4](https://github.com/sergiught/auth0-mock/commit/2be72a41b9f012a79008de78e11039f69e59a00e))
* drop COMPARISON.md and its references ([5676351](https://github.com/sergiught/auth0-mock/commit/567635117c8fcec9c1a5abada91736a53689548f))
* drop competitor references ([07e7e53](https://github.com/sergiught/auth0-mock/commit/07e7e53dac4c94d5b0fec6cc2c1b2dd426c4be9f))
* drop em-dashes in favour of colons, commas, and periods ([66bfb06](https://github.com/sergiught/auth0-mock/commit/66bfb0672bf7bf2c0e5e3b76f77bb1db52e2d6a1))
* examples/consumer demonstrates the OIDC + mgmt loop ([0796754](https://github.com/sergiught/auth0-mock/commit/0796754203452ba66df44327bf484ca30bfe59b5))
* **expectations:** clarify precedence — path concreteness is primary ([6db98ab](https://github.com/sergiught/auth0-mock/commit/6db98abc94c9156556ee8728151a9fb2c1c01a05))
* **expectations:** correct precedence prose and error-code coverage ([4efe817](https://github.com/sergiught/auth0-mock/commit/4efe81743ca5a91034e5e0eabe4c9458e18e974d))
* **expectations:** document nested request+response payload ([5f1ba13](https://github.com/sergiught/auth0-mock/commit/5f1ba13c28bb45bf35b6dacd183606d03a5d6f31))
* **expectations:** document the centralized /admin0/expectations API ([1084405](https://github.com/sergiught/auth0-mock/commit/10844058dba0f13709736cd658b24ce65cc48e68))
* **expectations:** fix stale MatchRegistration.feature reference ([2c41a93](https://github.com/sergiught/auth0-mock/commit/2c41a93224b81bb6df1bba957beb9684eea107e6))
* **expectations:** fix stale sibling refs in stripUpstreamProse comment ([5717277](https://github.com/sergiught/auth0-mock/commit/571727728fd33ebd79882883fb121d07dc833e26))
* **expectations:** reconcile CHANGELOG and tidy expectations vocabulary ([49c5826](https://github.com/sergiught/auth0-mock/commit/49c5826dddb64c47b939fcdc2ebd9d337086ef9b))
* humanize prose across README and docs/ ([30ce5e9](https://github.com/sergiught/auth0-mock/commit/30ce5e9663fe83f3f5bf060de6a69678d32f7e87))
* **notice:** tighten Auth0 spec attribution and refresh copyright year ([e6de6d9](https://github.com/sergiught/auth0-mock/commit/e6de6d98d8ad570bbe60138abfdd415e790332d2))
* **openapi:** add OpenAPI export section to ARCHITECTURE.md ([69f7684](https://github.com/sergiught/auth0-mock/commit/69f768435b6d5c5a0604f5f576c3e24e91156c1e))
* **openapi:** correct docs to reflect the skeleton, not a verbatim spec ([a952f33](https://github.com/sergiught/auth0-mock/commit/a952f33dc7d2f1ceceeada8abcc19545587403d9))
* **openapi:** document Postman and Insomnia import flow ([b22319f](https://github.com/sergiught/auth0-mock/commit/b22319f8f21e4649e585e9c44399a875918b2d2e))
* production Dockerfile and full README ([3ad46d2](https://github.com/sergiught/auth0-mock/commit/3ad46d2466b12a5aff1c6a1323488d5c4754b8ae))
* **readme:** add a table of contents with back-links per section ([80aef3f](https://github.com/sergiught/auth0-mock/commit/80aef3fce6089ef3cdf2b5052e264d5b2276dfd9))
* top-class README + ARCHITECTURE + COOKBOOK + COMPARISON + CONTRIBUTING + CHANGELOG ([2ac7db4](https://github.com/sergiught/auth0-mock/commit/2ac7db4727cca47ea83e9377e7f13d9bd0786aef))
* truthing pass — readyz, NOTICE, compose claim, env example, jwks iat doc ([e1ed7f3](https://github.com/sergiught/auth0-mock/commit/e1ed7f39aae6f175506fb8a98d50140992dc200f))
* verifying-releases section + audience-not-enforced note ([5d1899b](https://github.com/sergiught/auth0-mock/commit/5d1899b22579bb5357e55da4dcb79ef7f7e50c3a))


### Build

* add Makefile, docker-compose, dev Dockerfile ([9b667b1](https://github.com/sergiught/auth0-mock/commit/9b667b12257ba6d5cd44f9e3228f670ee57d5602))
* collapse to a single production Dockerfile at repo root ([3508b70](https://github.com/sergiught/auth0-mock/commit/3508b70cabe0582dd464d4d94dbd7e46b4b50925))
* **commitlint:** add commitlint v0.10.1 (config + Makefile target) ([ea76323](https://github.com/sergiught/auth0-mock/commit/ea7632348ecf762d3ece8b55363bdc3e851128c0))
* **dev:** native hot-reload via 'make watch' + air ([dfcd670](https://github.com/sergiught/auth0-mock/commit/dfcd67060a20e9237fdaf00e126d500a8c1ffccf))
* **lint:** add golangci-lint v2.5.0 (config + Makefile target) ([848ce53](https://github.com/sergiught/auth0-mock/commit/848ce5337eb901e9685b6c072be3c34ebf429856))
* **make:** default to a help target listing every command ([0cc19dd](https://github.com/sergiught/auth0-mock/commit/0cc19dd38aaf7dffa6e4b4581ae10a5aeeb086e4))
* **openapi:** add make target and bundler skeleton ([c0f9b12](https://github.com/sergiught/auth0-mock/commit/c0f9b12dd9026e50d504bec0e2e24d916465756b))
* **precommit:** add pre-commit framework hooks ([86de1ea](https://github.com/sergiught/auth0-mock/commit/86de1ea83f61f7ba5e1c8e8d887e61e5c72c7099))
* **vuln:** add govulncheck Makefile target ([82e12b2](https://github.com/sergiught/auth0-mock/commit/82e12b2b297c551bbdb43a6c8f2664ca10cd23b8))


### Chores

* pin first release at 0.225.0 (one per commit so far) ([48d5490](https://github.com/sergiught/auth0-mock/commit/48d5490e256378b4ff91bc95345634112a875a8e))

## Changelog

All notable changes are tracked in [GitHub Releases](https://github.com/sergiught/auth0-mock/releases) and generated into this file by [release-please](https://github.com/googleapis/release-please) from conventional-commit messages. Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
