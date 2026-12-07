# Running your own relay

The relay is a Supabase project with two tables and four functions. It stores only sealed
envelopes, so running your own doesn't make anything more secure cryptographically; it
removes your dependence on the shared one and keeps metadata (when your devices talk, and how
much) in an account you control.

1. Create a free project at [supabase.com](https://supabase.com).
2. In **SQL Editor**, run [`relay/schema.sql`](../relay/schema.sql).
3. In **Project Settings → API**, copy the project URL and the publishable (anon) key.
4. On the laptop, in `%LOCALAPPDATA%\Revenant\config.json`:

   ```json
   "relay_url": "https://YOUR-PROJECT.supabase.co",
   "relay_key": "sb_publishable_..."
   ```

5. Pair again: `revenant unpair`, then `revenant pair`. The pairing code carries the relay
   address and key, and the Android app stores them with that laptop's link. The Link screen
   shows which relay a link uses.

The web app only knows the shared relay; use the Android app with your own.

## Limits of the shared relay

`rv_open` is callable by anyone holding the public key, so a misbehaving client could create
mailboxes until the cap (5000) is reached, which would stop new pairings for everyone until
old mailboxes are cleaned up. Existing links keep working. Envelopes over 120 KB are refused.
If the shared relay is ever unavailable, self-hosting is the fix.
