# Restoring the database from a backup

Backups are made daily by `.github/workflows/db-backup.yml` and kept 90 days as workflow artifacts
(GitHub → Actions → db-backup → a run → Artifacts). Each file is `blood-diary-db-YYYYMMDD-HHMM.tgz.gpg`.

1. Download the artifact zip and unzip it.
2. Decrypt. Files made after 2026-12-21 with BACKUP_KEY set are locked with BACKUP_KEY immediately
   followed by BACKUP_PASSPHRASE (no space between them); older files with BACKUP_PASSPHRASE alone.
   Both are kept offline by the operator (GitHub cannot show a secret again once saved):
   `gpg -d blood-diary-db-….tgz.gpg > backup.tgz && tar xzf backup.tgz` → `app.sql`, `auth.sql`
3. Restore into the Supabase project (Session pooler connection string):
   - sign-in tables first: `psql "$DB_URL" -f auth.sql`  (only rows that are missing; existing ones conflict and can be skipped)
   - then the app tables: `psql "$DB_URL" -f app.sql`   (into an empty project, or after dropping the damaged tables)
4. Accounts deleted after the backup was taken must be deleted again (privacy policy, section 4).
5. Run `select watch.rebaseline();` and check the operator tab.

Records stay end-to-end encrypted throughout: a backup holds only ciphertext of the diaries.
