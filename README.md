# azure-keyvault-backup

Two small Python scripts for getting secrets out of and back into Azure Key Vault, using only the Key Vault REST API and a service principal. No Azure CLI or SDK needed.

- **`backup-keyvault.py`** exports every enabled secret (value, content type, tags, dates) to a timestamped file **encrypted with [age](https://age-encryption.org)** — a plain JSON copy never touches the disk — and prints SHA-256 checksums.
- **`kv-decrypt.sh`** decrypts a backup when you need a secret back; the age secret key is asked for with hidden input and never written to a file.
- **`restore-keyvault.py`** batch-writes secrets from a CSV. It validates the whole file before writing anything, supports `--dry-run`, skips unchanged values by default, recovers soft-deleted secrets on request, runs requests in parallel, and retries throttling (`429`) and `5xx` errors with backoff.

I wrote these to back up and seed the Key Vaults of production projects without clicking through the Azure Portal one secret at a time.

## Quick start

```bash
pip install -r requirements.txt
sudo apt install age                       # or see https://github.com/FiloSottile/age#installation
cp .env.example .env                       # fill in your vault, service principal and age public key
python backup-keyvault.py                  # → backups/keyvault_backup_<timestamp>.json.age
./kv-decrypt.sh --sha256 backups/keyvault_backup_<timestamp>.json.age
python restore-keyvault.py secrets.csv --dry-run
```

The full guide follows.

---

## Prerequisites

- Python 3.10 or higher
- An Azure service principal with **read access** to the Key Vault
- `age` — `sudo apt install age` (other systems: https://github.com/FiloSottile/age#installation)
- An age key pair (one-time setup, see below)

### One-time: create your age key pair

Turn off clipboard history (or use a private mode) first — you are about to copy a secret.
Start the command with a space so it stays out of your shell history:

```bash
 age-keygen
```

It prints two lines and writes no file:

```
# public key: age1...            ← goes into .env as AZURE_BACKUP_AGE_RECIPIENT (not secret)
AGE-SECRET-KEY-1...              ← the secret key: store it in your password manager ONLY
```

Store **both** lines in a secure note in your password manager, then `clear` the terminal and close it.
Do not keep the secret key on the machine that holds the backups. If you lose it, the backups cannot be decrypted.

---

## 1. Install Dependencies

```bash
pip install -r requirements.txt
```

---

## 2. Set Up Your `.env` File

Create a file named `.env` in the same folder as `backup-keyvault.py` and fill in your values:

```env
AZURE_KEYVAULT_URI=https://your-vault-name.vault.azure.net/
AZURE_TENANT_ID=your-tenant-id
AZURE_CLIENT_ID=your-client-id
AZURE_CLIENT_SECRET=your-client-secret
AZURE_GRANT_TYPE=client_credentials
AZURE_SCOPE=https://vault.azure.net/.default
AZURE_BACKUP_AGE_RECIPIENT=age1your-public-key
```

> ⚠️ **Never commit `.env` to Git.** Add it to your `.gitignore` immediately.

### Where to find these values

| Variable | Where to find it |
|---|---|
| `AZURE_KEYVAULT_URI` | Azure Portal → Key Vault → Overview → Vault URI |
| `AZURE_TENANT_ID` | Azure Portal → Azure Active Directory → Overview → Tenant ID |
| `AZURE_CLIENT_ID` | Azure Portal → App Registrations → your app → Application (client) ID |
| `AZURE_CLIENT_SECRET` | Azure Portal → App Registrations → your app → Certificates & secrets |
| `AZURE_GRANT_TYPE` | Always use `client_credentials` |
| `AZURE_SCOPE` | Always use `https://vault.azure.net/.default` |
| `AZURE_BACKUP_AGE_RECIPIENT` | The `age1...` **public** key from `age-keygen` (never the secret key) |

### Optional variables

| Variable | Default | Description |
|---|---|---|
| `AZURE_BACKUP_OUTPUT_DIR` | `./backups` | Folder where backup files are saved |

---

## 3. Run the Backup

```bash
python backup-keyvault.py
```

That's it. The script will:

1. Authenticate with Azure AD using your service principal
2. List all enabled secrets in the vault
3. Fetch the latest value of each secret
4. Encrypt everything in memory with your age public key
5. Save only the encrypted file (permissions `600`, owner-only)

Without `AZURE_BACKUP_AGE_RECIPIENT`, or with something that is not an `age1...` public key, the script stops **before** it reads anything from the vault.

---

## 4. Output File

Backups are saved to the `./backups/` folder (or your custom `AZURE_BACKUP_OUTPUT_DIR`) with a name like:

```
backups/keyvault_backup_20260314T120000Z.json.age
```

After decrypting, the JSON structure looks like this:

```json
{
  "metadata": {
    "vault_uri": "https://your-vault.vault.azure.net/",
    "backup_time": "2026-03-14T12:00:00+00:00",
    "secret_count": 12,
    "tool_version": "1.1.0"
  },
  "secrets": [
    {
      "name": "my-api-key",
      "value": "abc123...",
      "content_type": null,
      "tags": {},
      "enabled": true,
      "created": 1700000000,
      "updated": 1700000000,
      "expires": null
    }
  ]
}
```

Two **SHA-256 checksums** are printed at the end of the run:

- **backup content** — what you get back after decrypting. Save it: `./kv-decrypt.sh --sha256 <file>` must print the same value.
- **encrypted file** — to check the `.age` file itself has not changed.

---

## 4b. Decrypt a Backup

Only when you need a secret back. `kv-decrypt.sh` asks for the secret key with hidden input and passes it to age through a pipe — the key is never written to a file or to shell history.

```bash
# Check a backup decrypts to exactly what was backed up (compare with the logged content checksum)
./kv-decrypt.sh --sha256 backups/keyvault_backup_20260314T120000Z.json.age

# Show one secret
./kv-decrypt.sh backups/keyvault_backup_20260314T120000Z.json.age \
  | jq -r '.secrets[] | select(.name=="my-api-key") | .value'

# Show the whole backup (prints secrets to the terminal)
./kv-decrypt.sh backups/keyvault_backup_20260314T120000Z.json.age
```

Paste the `AGE-SECRET-KEY-1...` line from your password manager when asked.

> ⚠️ Avoid redirecting the output into a file — that recreates the plain backup on disk. If you must, use `/dev/shm` (memory) and delete it afterwards.

### Encrypt an older plain backup

```bash
age -r age1your-public-key -o backups/old.json.age backups/old.json
chmod 600 backups/old.json.age
./kv-decrypt.sh --sha256 backups/old.json.age   # must equal: sha256sum backups/old.json
shred -u backups/old.json
```

---

## 5. Required Azure Permissions

Your service principal needs the following **Key Vault access policy** (or RBAC role):

| Permission type | Required permissions |
|---|---|
| Secret permissions | `List`, `Get` |
| RBAC equivalent | `Key Vault Secrets User` |

To set this in the Azure Portal: **Key Vault → Access policies → Add Access Policy → Secret permissions: List + Get**.

---

## 6. Batch Insert Secrets from CSV

`restore-keyvault.py` writes many secrets at once from a CSV file. It uses the same `.env` file. Each row is sent as a `PUT /secrets/{name}` — the same call as setting a secret from Postman.

### CSV format

Only `name` and `value` are required:

```csv
name,value
feature-flag-enabled,true
api-key,abc123
```

All columns:

| Column | Required | Notes |
|---|---|---|
| `name` | yes | Letters, digits and hyphens only |
| `value` | yes | Quote it if it contains commas, e.g. `"a,b"` |
| `content_type` | no | e.g. `text/plain` |
| `tags` | no | `key=value` pairs separated by `;`, e.g. `env=prod;owner=team-a` |
| `expires` | no | `2027-12-31` or `2027-12-31T23:59:59Z` (UTC) |
| `enabled` | no | `true` / `false` — defaults to `true` |

Empty optional columns are not sent, so the new version has no content type, tags or expiry — just like a plain Postman call. If an existing secret had tags or an expiry, the new version will not have them unless you fill those columns in.

The whole file is validated first (invalid names, duplicates, empty values, bad tags/dates). If any row is invalid, nothing is written.

> ⚠️ CSV files contain secret values in plain text. `*.csv` is in `.gitignore` — delete the file when you're done.

### Commands

```bash
# Always preview first — nothing is written
python restore-keyvault.py secrets.csv --dry-run

# Write the secrets
python restore-keyvault.py secrets.csv
```

| Option | Description |
|---|---|
| `--dry-run` | Show what would be created / updated / skipped without writing |
| `--vault URI` | Target a different vault than `AZURE_KEYVAULT_URI` |
| `--mode skip-unchanged` | **Default.** Skip secrets whose current value already matches |
| `--mode skip-existing` | Never touch secrets that already exist |
| `--mode overwrite` | Always write (creates a new version every time) |
| `--only "prod-*,api-key"` | Only process these names / patterns |
| `--exclude "legacy-*"` | Skip these names / patterns |
| `--workers 5` | Number of parallel requests (default 5) |
| `--recover-deleted` | Recover soft-deleted secrets before writing them |

Sample output:

```
INFO      [CREATE]    feature-flag-enabled
INFO      [SKIP]      api-key                          (unchanged)
INFO      [UPDATE]    db-password                      (value differs)
WARNING   [CONFLICT]  old-token                        (soft-deleted; use --recover-deleted or purge it)
INFO      Summary: 1 create, 1 update, 1 skip, 1 conflict, 0 failed
```

The script exits with code `1` if any secret failed or conflicted. Throttling (`429`) is retried automatically.

### Required permissions

| Permission type | Required permissions |
|---|---|
| Secret permissions | `Get`, `Set` (+ `Recover` for `--recover-deleted`) |
| RBAC equivalent | `Key Vault Secrets Officer` |

---

## Troubleshooting

**`Missing required environment variable`**
→ Check your `.env` file is in the same directory as the script and all variables are filled in.

**`Token request failed [401]`**
→ Double-check `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET`, and `AZURE_TENANT_ID`.

**`Failed to list secrets [403]`**
→ Your service principal lacks permissions on the Key Vault. See Section 5 above.

**`AZURE_BACKUP_AGE_RECIPIENT is not set` / `does not look like an age public key`**
→ Put the `age1...` **public** key in `.env`. Never the `AGE-SECRET-KEY-1...` line.

**`The 'age' command is not installed`**
→ `sudo apt install age`.

**`no identity matched any of the recipients`** (when decrypting)
→ The backup was encrypted to a different age key. Use the secret key that belongs to the public key in `.env` at backup time.

**`ModuleNotFoundError: No module named 'dotenv'`**
→ Run `pip install -r requirements.txt`.
