# fucf mail: a domain mailbox as one Worker

Mail for your domain comes in through fucf's Email Routing, is stored in D1
and KV, and is read in a web inbox at e.g. `https://mail.example.com`, behind
a sign-in at the fleet's OAuth site (the built-in auth service or the
`workers/auth` Worker; any OpenID Connect provider with the code flow and
PKCE works). Mail goes out through the Worker's `send_email` binding
`SEND_EMAIL` (see "Sending" below), and a copy is kept in the mailbox's Sent
folder.

- `src/mime.js` parses MIME: multipart, quoted-printable and base64, RFC 2047
  encoded words and RFC 2231 parameters, every charset `TextDecoder` knows
  (GBK, GB18030, Big5, Shift_JIS, ...), format=flowed, with limits on depth,
  parts, header size, addresses and attachment sizes.
- `src/worker.js` is the Worker: delivery, storage, sign-in, the JSON API, the
  sanitized HTML view.
- `src/ui.js` is the inbox page (works on phones too).
- `worker.js` is the three joined into the one file that is uploaded
  (`node workers/mail/build.mjs`; CI checks it is up to date).

## What it does

- Mailboxes, each with one or more addresses. `*@example.com` is that
  domain's catch-all, `*` takes everything, and `name+tag@` goes to `name@`.
  Mail for an address no mailbox has is refused (`550`).
- People are known by their `sub` at the OAuth site, never by an e-mail
  address (which a password account there can type in unchecked). Whoever has
  the role `admin` there, or is listed in `ADMIN_SUBS`, is an administrator
  here: they make mailboxes and pick who may read each one, from the people
  who have signed in once. Administrators see every mailbox.
- Everyone can also make mailboxes of their own, in the inbox's sidebar: an
  address with a prefix they choose (lower-case letters, digits, `.`, `_`,
  `-`) at one of the domains the administrators open for this (all of them
  unless narrowed in 管理 → 设置). Only they read it, and they can delete it
  with its mail. How many each person may have is a quota: it comes from
  their role (the default role "普通用户" allows 3, changed in 管理 → 设置;
  more roles in 管理 → 用户和额度) or is set for that one person; `-1` is
  no limit, `0` none.
- 管理 → 设置 can close sign-ups: then only people who have signed in here
  before, and administrators, get in.
  Administrators have no limit and may use any prefix. People cannot take
  a reserved prefix (`admin`, `postmaster`, `abuse`, ... editable), an
  address that has had mail before (say through a catch-all, where it may be
  someone's sign-in address somewhere), or an address someone else had and
  deleted.
- Inbox, archive, flagged, drafts, spam, trash (emptied after `TRASH_DAYS` by
  the cron); read/unread, search (subject, sender, recipients, attachment
  names and the start of the text), bulk actions, attachment and `.eml`
  download.
- A mail's HTML is shown in a sandboxed frame with a CSP that allows no
  scripts, after taking out active elements, event attributes and
  `javascript:` links. Remote images (tracking pixels) are blocked until the
  reader asks for them; `cid:` images are shown. Attachments a browser could
  run as a page are always downloaded, never shown.
- The same message delivered twice (a retry, or two of its addresses) is kept
  once. Writes are idempotent statements, as D1 replication across nodes
  needs.
- Limits: messages up to `MAX_MESSAGE_MB` (default 20, at most 25, which is
  also fucf's SMTP limit), attachments up to 16 MiB each and 40 MiB together,
  the original `.eml` kept for download up to 16 MiB (a Worker response
  carries at most that much).

## Needs

The fucf build with native base64 and `TextDecoder` encodings (this branch):
without it, GBK and other non-UTF-8 mail is shown undecoded and a message of
a megabyte or more runs out of time (the sender gets `451` and retries).

## Deploying

In the panel (or with the API, `$BASE` and `$TOKEN` as in docs/api.md):

1. Make a D1 database and a KV namespace (`mail`).
2. Upload the Worker: `curl -X PUT $BASE/workers/scripts/mail -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/javascript" --data-binary @workers/mail/worker.js`
3. Register a client at the OAuth site (its admin page, "客户端"): a public
   client with PKCE, redirect URI `https://mail.example.com/auth/callback`.
   It can be marked trusted to skip the consent screen.
4. Settings of the Worker (`PATCH /workers/scripts/mail/settings`):
   ```json
   {
     "d1_bindings": { "MAIL_DB": "<d1 id>" },
     "kv_bindings": { "MAIL_KV": "<kv id>" },
     "vars": {
       "ISSUER": "https://auth.example.com",
       "CLIENT_ID": "<client id>",
       "SESSION_SECRET": "<a long random string>",
       "MAIL_DOMAINS": "example.com"
     },
     "crons": ["17 4 * * *"]
   }
   ```
   Optional: `CLIENT_SECRET` (for a confidential client; variables are plain
   text here, so a public client is better), `ADMIN_SUBS`, `MAX_MESSAGE_MB`,
   `TRASH_DAYS`, and `AUTHORIZE_URL` / `TOKEN_URL` / `USERINFO_URL` for a
   provider whose endpoints are not `ISSUER/authorize`, `/token`, `/userinfo`.
5. A proxied record for `mail.example.com` and a route `mail.example.com/*`
   to the Worker (or a Worker custom domain).
6. Email Routing for the zone: turn it on, add a rule with address `*`,
   action "worker", Worker `mail` (or one rule per address), and the MX/SPF
   records the zone's e-mail page lists. Nodes need `--smtp-listen`.
7. Open `https://mail.example.com`, sign in as an administrator, make a
   mailbox with its addresses and members.

Updating an existing deployment is uploading the new `worker.js` over the old
one. The database is brought up to date on the first request; version 4
(own mailboxes, roles, quotas) only adds tables, so every mailbox and
message stays as it was.

## Sending

1. The zone of the addresses has a DKIM key in fucf (its e-mail page), and
   its SPF allows the fleet's sending nodes (the same page offers the fix).
2. Give the Worker the binding: `PATCH /workers/scripts/mail/settings` with
   `{"send_email_bindings": {"SEND_EMAIL": {}}}` (or the 发信绑定 field in
   the panel). Another name works with the variable `SEND_BINDING`.
3. The Worker has to be an administrators' Worker to send to any address; a
   user's Worker sends only to that user's verified destination addresses.

The compose window sends plain text (UTF-8) with From, To, Cc (Bcc only in
the envelope), Subject, Date, Message-ID and, for a reply, In-Reply-To and
References. Without the binding, `POST /api/send` answers
`501 send_not_configured` and the window keeps the mail as a draft; when fucf
refuses it, `502 send_failed` with the reason in `detail`.

## Tests

```sh
node --test workers/mail/worker.test.mjs                  # parser, delivery, sign-in, permissions, sanitizer
python3 workers/mail/local_test.py target/release/fucf    # end to end on a real fucf: SMTP in, OAuth, inbox API
```
