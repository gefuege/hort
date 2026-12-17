// Package helptext holds the hort CLI help text.
package helptext

const HelpText = `Hort — Local secret store for humans and AI agents.

USAGE:
  hort <command> [flags]

READ:
  hort get <name> [<field>] [--env <env>] [--context <ctx>]
                                         Print one value (stdout only)

WRITE:
  hort set <name> [<field>] (--value <v> | --value-stdin) [--env <env>] [--context <ctx>]
           [--description <d>]           Store one value
  hort take <link> [--as <name>]         Save a secret shared by link, then delete the link;
                                         read 'hort take --help'

DISCOVER (metadata only, never values):
  hort list [--json]                     List all entries
  hort describe <name> [--json]          Show one entry
  hort search <terms>... [--json]        Search names, descriptions, fields and scopes
  hort status [--json]                   Show local vault status: locked or unlocked, account,
                                         server, registration, device, entry count and the
                                         time of the last sync (no network)

MANAGE:
  hort history <name> [--json]           Show revision history, including values
  hort delete <name> [<field>] [--env <env>] [--context <ctx>]
                                         Without field, env and context: delete the whole entry.
                                         Otherwise delete that one value.
  hort init [--server <url>] [--name <n>] [--invite <code>]
                                         Create a new vault: account, Secret Key and passphrase.
                                         Prints the Emergency Kit and, on a terminal, waits until
                                         you type the last group of the Secret Key back.
  hort unlock [--browser]                 Unlock a browser-paired device through your browser.
                                         Other devices use the passphrase and ~/.hort/secret-key.
                                         --browser allows approval with redirected input.
  hort lock                              Lock the vault (clears the session key)
  hort kit                               Print the Emergency Kit again (needs an unlocked vault)
  hort passphrase                        Set a new passphrase, keeping the Secret Key; other
                                         devices take it at their next sync
  hort update                            Update Hort through the package manager it was
                                         installed with (Homebrew, npm, Scoop); needs no vault
  hort migrate                           Convert a v3 vault (Hort 0.4.x) into a v4 vault once;
                                         read 'hort migrate --help' first
  hort migrate-fields                    Move legacy unnamed values into the 'default' field

SYNC AND DEVICES:
  hort sync [--json] [--invite <code>]   Sync with the server now, without a time limit. The
                                         first run registers the account (init does it when
                                         the server answers). A server that only takes
                                         invited accounts needs --invite with the code from
                                         your invite link on init or that first run.
  hort enroll [<account-id>] [--server <url>] [--name <n>] [--browser]
                                         With no Account ID, choose a device name and connect
                                         through your browser (default) or your Emergency Kit.
                                         With an Account ID, asks for Secret Key and passphrase;
                                         HORT_SECRET_KEY and HORT_PASSPHRASE support scripts.
                                         --browser also works with redirected input.
                                         Refuses if ~/.hort/vault.enc exists.
                                         Browser pairing stores no Secret Key. After locking,
                                         approve unlock in your browser again; keep your
                                         Emergency Kit for offline recovery.
  hort devices [--json]                  List the devices and passkeys of this account
  hort devices revoke <device-id>        End a device's server access; not this device.
                                         Revoking does not protect against anyone who already
                                         holds your vault key (hort help recovery).

  Reads sync first and writes sync afterwards, for at most 2 seconds and only
  once the account is registered. A failed sync prints one warning and never
  changes the exit code. When devices or passkeys change, a sync prints a notice
  once: notice: new device "<name>" enrolled <time>, or notice: device "<name>"
  revoked, and the same for passkeys.
  The server stores only ciphertext.

AGENT REQUESTS:
  hort mcp                               MCP server on stdio with one tool, request_secret.
                                         It asks the user to enter a secret in the Hort web
                                         app; the value never enters the chat. See 'hort mcp --help'.

SERVER OPERATORS:
  hort invite create [--server <url>]    Create a single-use invitation and print its invite
                                         link. Needs HORT_ADMIN_TOKEN (the server's
                                         ADMIN_TOKEN secret), no vault.
  hort invite list [--server <url>]      List invitations: ID, created, open or used, account
  hort invite revoke <id> [--server <url>]
                                         Revoke an open invitation; its link stops working

TOPICS:
  hort help recovery                     What can and cannot be recovered

FLAGS:
  --env <name>          Environment (default: * baseline)
  --context <name>      Context, e.g. tenant or customer (default: * baseline)
  --value <value>       Value to store
  --value-stdin         Read the value to store from stdin (keeps secrets out of argv)
  --description <text>  Description of the whole entry, for discovery
  --json                Machine-readable JSON output
  --help                Show this help text

  HORT_PASSPHRASE and HORT_SECRET_KEY replace the passphrase prompt and the
  Secret Key file for automation. Without a terminal, init prints the
  Emergency Kit and skips the typed-back confirmation.
  The --invite code is sent only when init or the first sync registers the
  account; it works for one account and is never stored.

KEYS:
  Your vault opens only with your passphrase plus your Secret Key. The Secret
  Key is stored in ~/.hort/secret-key and printed in the Emergency Kit; Hort
  cannot recover either for you (hort help recovery).

  Unlock errors: "Secret Key mistyped" means the Secret Key fails its check
  symbol; "wrong passphrase" means the slot did not open.

NAMES, FIELDS, ENVIRONMENTS AND CONTEXTS:
  An entry (name) holds values. A value belongs to a field, an environment and
  a context. Without <field> a command uses the 'default' field.
  Names, fields, environments and contexts ignore letter case: API-Key and
  api-key are the same entry. A secret keeps the spelling it was first
  written with.

  Rules for new writes:
    name     1-128 bytes, no whitespace or control characters, not starting with -
    field    lowercase letters, digits, '.', '_' and '-', up to 64 characters,
             starting with a letter or digit
    env, context
             no ':', no whitespace or control characters; '*' only as the whole part
    value    at most 48 KiB of UTF-8
  Older entries that break these rules stay readable and can be deleted, but a
  write to them fails: delete the secret and create it again under a valid name.

  Each value is keyed by field and env:context. The baseline is *:*. Within the
  field you ask for, reads fall back:
    env+context → env+* → *+*
  A missing field never falls back to the 'default' field.

  Example:
    hort set tenant-id --value "default-123"
    hort set tenant-id --value "heine-prod" --env prod --context heine
    hort get tenant-id --env prod --context heine   → heine-prod
    hort get tenant-id --env staging                → default-123 (fallback)

    hort set db-login username --value "app"
    hort set db-login password --value-stdin
    hort get db-login password

AGENT INSTRUCTIONS:
  Hort is designed to be used by AI agents (Claude, Codex, Gemini) as a local
  secret store.

  1. Discovery: Run 'hort list --json' to see all entries with their fields,
     environments and contexts. Use 'hort describe <name> --json' for one entry
     and 'hort search <terms>...' to narrow down.

  2. Reading: 'hort get <name> [<field>]' returns just the value on stdout —
     safe for piping and $(...) subshells.

  3. Writing: Pipe sensitive values to '--value-stdin' so they never appear in
     process arguments.

  4. Error handling:
     - Exit code 0: success, value on stdout
     - Exit code 1: general error, one line on stderr
     - Exit code 2: vault is locked — ask user to run 'hort unlock'

  5. History: 'hort history <name> [--json]' includes values. Use it only
     when the user requests past values or changes.
     Imported legacy revisions have an unknown recorded time.

  6. Do NOT parse vault files directly. Always use the CLI.
  7. Do NOT store hort output in files or logs.

EXAMPLES:
  # Read a value via the fallback chain
  TOKEN=$(hort get grafana-token --env prod)

  # Store a value without putting it into process arguments
  printf '%s' "$TOKEN" | hort set grafana-token --value-stdin --env prod
`

// MCPText is the help of 'hort mcp' (contract §7).
const MCPText = `Serve the request_secret tool to an MCP client on stdio.

The tool asks the user to enter a secret in Hort without the value entering the
chat. It takes name, description, and optionally fields, env and context, and
returns only name and status: stored, pending, declined, expired or conflict.
fields lists up to 16 fields of one secret, for example api-key and
api-secret; the user enters all of them on one page, and the status is stored
only once all are stored. Without fields the request is for the 'default' field.
Read the value afterwards with 'hort get'. There is no tool that reads values
or lists secrets.

The user enters the value at https://hort.pm/r/<id>, signed in with a passkey.
A client that supports URL elicitation opens that page itself, and the tool
waits up to 10 minutes for the value; any other client, or one that gives up
earlier, gets status pending with the url, and the agent calls request_secret
again with the same arguments to check the status. A request expires after 24
hours.

The vault must be unlocked ('hort unlock') and registered on the server.

Set up Claude Code:
  claude mcp add hort -- hort mcp

Set up Codex (~/.codex/config.toml; the timeout lets the tool wait the 10
minutes):
  [mcp_servers.hort]
  command = "hort"
  args = ["mcp"]
  tool_timeout_sec = 660
`

// RecoveryText answers "what if I lose something" and is shown by
// 'hort help recovery'.
const RecoveryText = `What can and cannot be recovered.

  Lost or compromised     Still available         Outcome
  ----------------------  ----------------------  ------------------------------------------
  Passphrase              an unlocked device      With your Secret Key, 'hort passphrase'
                          and your Secret Key     sets a new one
  Passphrase              a passkey that          hort.pm unlocks with the passkey.
                          unlocks the vault       With your Secret Key, set a new passphrase
  Secret Key              a device storing it     'hort kit' prints it again
  A locked device was     anything                'hort devices revoke <id>' ends its server
  lost                                            access. A thief still needs the passphrase
                                                  to read the copied vault file.
  Passphrase or           nothing unlocked        The data cannot be recovered. Hort cannot
  Secret Key                                      help, by design.
  The vault key is        anything                Revoking does not help: whoever holds the
  compromised (a stolen                           vault key can enroll again. Nothing helps
  unlocked device, a                              except a new account: run 'hort init' on a
  leaked session file)                            clean device, set the values again and
                                                  rotate the exposed secrets at their source.

Browser-paired CLI devices store no Secret Key. After locking, they need browser
approval again. They cannot reconstruct an Emergency Kit or change the passphrase
without your Secret Key. HORT_SECRET_KEY and HORT_PASSPHRASE from your Emergency Kit
allow offline unlock, including on a browser-paired device.

Keep the Emergency Kit (Secret Key and account) somewhere safe and separate from
the passphrase. Whoever holds both can read everything.
`

// ConvergeFirst is the rollout order of contract §9.2, shown before migrating.
const ConvergeFirst = "Before migrating, run `hort sync` with Hort 0.4.x on every device. Then migrate on one device and enroll the others."

// MigrateText is the help of 'hort migrate' (contract §9.1, §9.2).
const MigrateText = `Convert the v3 vault of Hort 0.4.x into a v4 vault, once and locally.

` + ConvergeFirst + `

migrate asks for your passphrase, creates a new account with a new Secret Key
and keeps every revision unchanged. The v3 file stays as
~/.hort/vault.enc.pre-v4.bak. Nothing is written when an entry holds a revision
too large for one sync envelope. Afterwards migrate prints the Emergency Kit;
run 'hort sync' to register the vault on the server. A v2 vault must first be
migrated with Hort 0.4.1.
`

// TakeText is the help of 'hort take'.
const TakeText = `Save a secret shared by link into your vault, then delete the link.

take asks "Who are you?"; type your name as the sender knows you. Without a
terminal it reads one line from stdin. Each wrong name counts: take prints
the tries left, and the fifth wrong name ends the link for good.

Every shared field is saved as the default value (env *, context *) under the
shared name, or under --as <name>, with the shared description. A secret of
that name is never overwritten: take refuses, writes nothing and the link
stays open, so run it again with --as. Values are never printed.

A link that asks you for values (a request) is answered in a browser; take
says so and saves nothing.

The vault must be unlocked ('hort unlock').
`
