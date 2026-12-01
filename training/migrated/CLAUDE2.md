# MedCare CRM — PCI DSS / PII Audit Notes (Documentation Only)

> **Status:** Reference document only. This is not loaded as project instructions and
> no code was changed. Source of truth for rules remains `migrated/CLAUDE.md`.
>
> **Scope:** `includes/helpers.php`, `classes/PatientManager.php`,
> `classes/BillingManager.php`, `logs/app.log` (plus `config/config.php` and
> `config/db.php`, read because the scoped files depend on them).
>
> **Redaction note:** Every sensitive value from `logs/app.log` is shown below as
> `[REDACTED:<type>]`. Do not paste the original values into tickets, prompts, or PRs.

---

## 1. Confirmed Findings — places sensitive data is written

### 1.1 Writes to the log file (`logs/app.log`)

| # | Location | What is written | Data class | Severity |
|---|----------|-----------------|------------|----------|
| L1 | [helpers.php:88-92](../includes/helpers.php#L88-L92) | ⚠️ **`log_crm_event()` writes `json_encode($context)` as-is.** It has no allow-list, no redaction and no masking, so any field a caller passes ends up on disk. It is the shared root cause of L2 and L3. | Any | **Critical** |
| L2 | [BillingManager.php:89-94](../classes/BillingManager.php#L89-L94) | ⚠️ **`'card_input' => $card_number`.** The raw card number the caller supplied goes straight into the log. | PAN (PCI DSS Req. 3.3 / 3.4) | **Critical** |
| L3 | [PatientManager.php:105](../classes/PatientManager.php#L105) | ⚠️ **`'payload' => $data`.** The whole unfiltered request goes to the log: `national_id`, `dob`, `address`, `phone`, `email`, `insurance_provider`, `insurance_policy_no` and names. | National ID, PII, PHI-adjacent | **Critical** |
| L4 | [helpers.php:91](../includes/helpers.php#L91) | `@file_put_contents(...)`: the `@` hides write errors, so logging failures go unnoticed. The code sets no file permissions and has no rotation or retention. | Integrity / retention | Medium |

### 1.2 Writes to the PHP error log or the browser

| # | Location | What is written | Data class | Severity |
|---|----------|-----------------|------------|----------|
| E1 | [db.php:41](../config/db.php#L41) | ⚠️ **`error_log('[DB ERROR] ... | SQL: ' . $sql)`.** When a query fails, the full SQL text is logged. If the `INSERT INTO patients` at [PatientManager.php:98-100](../classes/PatientManager.php#L98-L100) fails, the log gets `national_id`, `address`, `phone`, `email` and `insurance_policy_no` in clear text. A failed payment `INSERT`/`UPDATE` logs amounts and tenant IDs. | National ID, PII, financial | **High** |
| E2 | [config.php:8](../config/config.php#L8) + [db.php:25,29](../config/db.php#L25) | `display_errors = 1` and `die(... mysql_error())`. DB errors, and possibly SQL fragments, are shown to the end user's browser. | Infra details, possible PII | High |

### 1.3 Writes to the database

| # | Location | What is written | Data class | Severity |
|---|----------|-----------------|------------|----------|
| D1 | [PatientManager.php:84,98-100](../classes/PatientManager.php#L84) | `national_id` and `insurance_policy_no` are stored as plaintext columns. Nothing encrypts or tokenises them at the column or field level. | National ID | High |
| D2 | [helpers.php:74-81](../includes/helpers.php#L74-L81) | ⚠️ **`encrypt_note_legacy()` silently falls back to `base64_encode($plaintext)` when mcrypt is missing**, which is always the case on PHP ≥ 7.2. Base64 is encoding, not encryption, so on PHP 8.3 clinical notes would be stored readable. | Clinical notes (PHI) | **Critical (on PHP 8.3)** |
| D3 | [config.php:22](../config/config.php#L22) + [helpers.php:76](../includes/helpers.php#L76) | The crypto key is hard-coded in source (`LEGACY_CRYPTO_KEY`) and committed to git. The IV is derived from the key, so it is static and the encryption is deterministic. | Key management (PCI DSS Req. 3.6) | High |

### 1.4 Data exposed to the wrong reader (not a disk write, but the same audit concern)

| # | Location | Issue | Severity |
|---|----------|-------|----------|
| X1 | [PatientManager.php:38](../classes/PatientManager.php#L38) | ⚠️ **The `OR` conditions are not wrapped in parentheses, so a search returns other tenants' patients** (MED-101). `logs/app.log` line 4 shows this happened. | **Critical** |
| X2 | [PatientManager.php:69](../classes/PatientManager.php#L69) | `SELECT *` returns `national_id` and `insurance_policy_no` to every caller, including ones that only need to display data. | Medium |

### 1.5 Sensitive content already in `logs/app.log` (and in git)

`training/logs/app.log` and `training/logs/php_errors.log` are **tracked in git** (`git ls-files`).
The repo has no `.gitignore`. Everything below is therefore in the commit history.

| Log line | Content (redacted) | Issue |
|----------|--------------------|-------|
| [app.log:1](../logs/app.log#L1) | `"card_input":"[REDACTED:card-like value]"` | ⚠️ **A card field was persisted.** The value looks like a test placeholder, but the field should never exist in a log. |
| [app.log:2](../logs/app.log#L2) | `"card_input":""` | The field is written even when empty, which shows the log schema itself carries card data. |
| [app.log:3](../logs/app.log#L3) | `first_name`, `last_name`, `national_id`, `phone`, `mrn` → all `[REDACTED:PII]` | ⚠️ **A full national ID plus name and phone are in clear text.** |
| [app.log:4](../logs/app.log#L4) | `keyword="[REDACTED:surname]"` | A search term that is a patient surname is logged. The line also records a cross-tenant leak (X1). |
| [app.log:5](../logs/app.log#L5) | Full `UPDATE invoices ...` SQL with amounts | Raw SQL is in the log (see E1). |

---

## 2. Hypotheses (not verified)

- **H1:** App.log line 5 has the format `[ERROR] [DB ERROR] ...`, which does not match the output of `error_log()` at [db.php:41](../config/db.php#L41). Another code path outside the reviewed files may be forwarding DB errors to `log_crm_event()`. Needs a search across the whole legacy tree.
- **H2:** `logs/` sits inside the application directory. If the web server document root is `training/`, then `logs/app.log` may be downloadable over HTTP. Needs a check of the web server config.
- **H3:** The seed and fixture files under `training/database/*.sql` were not reviewed here. They probably contain `national_id`, card or patient fixtures and are also committed to git.

## 3. Missing Requirements

- No documented log retention period, rotation policy or access-control requirement for `logs/`.
- No defined list of which fields may appear in logs (a logging allow-list).
- No requirement defines what "test data" must look like in fixtures (for example, which test PAN ranges and synthetic ID formats are allowed).

---

## 4. Three rules the team must follow before sharing logs or fixtures

### Rule 1 — Redact, then verify, before anything leaves your machine
Before you share a log, fixture, SQL dump, screenshot or AI prompt, mask or remove every
card number (PAN), CVV, `national_id`, DOB, address, phone, email, insurance policy number,
patient name and clinical note. Then **run a pattern scan on the redacted copy** and confirm
it finds nothing. Patterns to scan for: 13–19 digit card patterns, national-ID formats such as
`[STFGM]\d{7}[A-Z]`, emails and phone numbers. "I looked at it" is not enough. Share only the
scanned, redacted copy, never the original file.

### Rule 2 — Fixtures must be synthetic, never copied from real data
Test fixtures and seed files may contain **only fabricated data**: the official test PANs
published by the card networks or payment gateway, IDs that clearly fail checksum validation,
and `example.com` email addresses. Never copy rows from a production or shared database into a
fixture, even "temporarily". Every fixture file must start with a header comment stating that
its data is synthetic.

### Rule 3 — Logs and secrets never go into git or chat
`logs/`, `*.log`, database dumps and `.env` files must be listed in `.gitignore`, and must never
be committed, attached to tickets or pasted into chat or AI tools. If one is ever committed,
treat it as a security incident:
1. Report it to the security owner.
2. Rotate any exposed keys.
3. Purge the file from git history.

Deleting the file in a new commit is **not** enough, because the history keeps it.

---

## 5. Recommended remediation (for the PHP 8.3 migration, `migrated/`)

1. Change `log_crm_event()` so it uses an **allow-list** of loggable keys. Mask anything else as
   `***`, and never accept `card_*`, `national_id` or `payload` keys.
2. Remove the `card_number` parameter from the logging call in `recordPayment()` entirely. Card
   data should never reach this code path at all; the payment gateway should handle it.
3. In `createPatient()`, log only `patient_id`, `tenant_id` and the actor.
4. In `db_query()` and its PDO replacement, log only the error code and a query identifier, not
   the bound SQL or parameter values.
5. Replace `encrypt_note_legacy()` with `sodium_crypto_secretbox` or `openssl_encrypt`
   (AES-256-GCM) using a random IV and a key loaded from the environment or a KMS. Remove the
   base64 fallback.
6. Set `display_errors = 0` in every non-dev environment.
7. Add a `.gitignore` for `logs/`. Purge the existing `logs/*.log` files from git history and
   regenerate any committed test data.
