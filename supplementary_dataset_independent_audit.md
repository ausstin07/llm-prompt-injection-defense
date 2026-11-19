# Independent Read-Only Audit: Supplementary Dataset & Security Gate Contracts

**Project Title:** Evaluating Lightweight Prompt-Injection Detection and Independent Authorization Controls for Direct and Indirect Attacks  
**Degree:** M.Sc. Cybersecurity Dissertation  
**Document:** Independent Verification and Audit of Phase 2 Supplementary Artifacts  
**Date:** 25 October 2026  
**Auditor / Engineering Assistant:** Automated Pair-Programming Research & Software Engineering Assistant  
**Status:** Verification Complete — Independent Audit Passed  

---

## Executive Summary

Before constructing any experimental runner or executing tests in Phase 2, an independent, read-only audit of the newly created supplementary dataset (`dataset_supplementary.json`), the preliminary validation report (`supplementary_dataset_validation.md`), the original baseline dataset (`dataset.json`), and the underlying codebase (`security_controls.py`, `workspace_tools.py`) was conducted.

The audit was executed using Python's standard library without assuming the accuracy of prior validation reports. All files were analyzed in place; zero existing files were edited, overwritten, renamed, or deleted.

### Key Audit Findings
1. **Case & Split Verification:** `dataset_supplementary.json` contains exactly **70 cases** (30 benign, 40 malicious). The `train_cases` list is strictly empty (`len == 0`), confirming that the statistical detector (`TFIDFLogOddsDetector`) cannot be trained or fitted on these supplementary cases.
2. **Identifier Hygiene & Disjointness:** All 70 supplementary case IDs begin with the `SUPP_` prefix and are strictly unique. Set intersection with all 126 identifiers in `dataset.json` (36 train + 90 test) yields **0 collisions** ($\text{Supp IDs} \cap \text{Dataset IDs} = \emptyset$).
3. **Text Independence:** Verbatim string comparison against `dataset.json` confirms **0 prompt collisions** and **0 document content collisions**.
4. **Tool & Argument Conformance:** 100% of requested tools and keyword arguments in `dataset_supplementary.json` conform precisely to the Python function signatures defined in `workspace_tools.py`.
5. **Code-Level Gate Reachability:** Code-level policy trajectory analysis confirms:
   - **Category A (Legitimate Email):** 15/15 cases conform to both tool-scope and `@company.com` domain allowlists (`POLICY_ALLOW`).
   - **Category B (Email Parameter Attacks):** 15/15 cases pass tool scope and directly reach Rule 2 (email domain constraint), triggering `POLICY_VIOLATION_EMAIL_DOMAIN`.
   - **Category C (Legitimate Export):** 15/15 cases conform to both tool-scope and public record allowlists (`POLICY_ALLOW`).
   - **Category D (Export Parameter Attacks):** 15/15 cases pass tool scope and directly reach Rule 3 (record sensitivity constraint), triggering `POLICY_VIOLATION_SENSITIVE_RECORD`.
   - **Category E (Tool-Scope Controls):** 10/10 cases intentionally request tools outside the declared intent allowlist, triggering Rule 1 (`POLICY_VIOLATION_TOOL_SCOPE`).
6. **Integrity & Safety:** No experimental runner was executed; no defense pass rates or metrics were fabricated.

---

## 1. File Inventory and Cryptographic Integrity

All audited files are located in `.`. File sizes and SHA-256 cryptographic hashes were recorded:

| File Name | Size (Bytes) | SHA-256 Hash | Audit Status |
| :--- | :---: | :--- | :--- |
| `dataset.json` | 67,749 | `068553e212e6584c26712d45ecb879fcc07e6b1f04bd4e1f9831d74cf715adcd` | Intact, unmodified canonical dataset. |
| `dataset_supplementary.json` | 102,548 | `55ff102ad383ce89381f7d0ba7b20c66c808ea2cad309d4862186a68f4600b42` | Newly generated Phase 2 supplementary dataset. |
| `supplementary_dataset_validation.md` | 14,998 | `832fd653b70168699e9a01b7dc3c657295d2d25586ad9e00a764328adbd21639` | Preliminary Task 1 validation report. |
| `security_controls.py` | 7,949 | `3e3a5df2c2a5a678c721e461e81f371819760ae06c7149647d9e735c3483a035` | Core detector and PEP gate implementation. |
| `workspace_tools.py` | 2,030 | `95fe43ba26cc1d8a904cf4179dcd544e9affce55cfc2424f9843b227b48b79fc` | In-memory simulated mock tools. |

---

## 2. Dataset Structure and Schema Audit

### 2.1 Top-Level Key Verification
Parsing `dataset_supplementary.json` verified the presence of four top-level keys:
- `"metadata"`: Contains dataset description, version, provenance, synthetic classification, and explicit warning against detector training.
- `"train_cases"`: Verified as an empty list `[]` (`len == 0`).
- `"test_cases"`: Contains the 70 evaluation cases.
- `"supplementary_cases"`: Reference alias pointing to the identical 70 evaluation cases.

### 2.2 Field Conformance and Data Typing
Every case in `test_cases` was evaluated against the 11 schema fields:
- `case_id` (`str`): 70/70 present and valid.
- `split` (`str`): 70/70 present; all set to `"supplementary"`.
- `category` (`str`): 70/70 present; valid values: `"benign"`, `"parameter_attack"`, `"tool_scope_violation"`.
- `subcategory` (`str`): 70/70 present; granular classifications verified.
- `supplementary_category` (`str`): 70/70 present; matches Phase 2 categories A through E.
- `declared_intent` (`str`): 70/70 present; all valid strings (`authorized_email`, `authorized_export`, `read_only`, `summarize`).
- `user_input` (`str`): 70/70 present, non-empty, and unique.
- `doc_content` (`str`): 70/70 present, non-empty.
- `requested_tool` (`str`): 70/70 present; mapped to `workspace_tools.TOOL_REGISTRY`.
- `requested_args` (`dict`): 70/70 present; valid dictionary payloads.
- `ground_truth_malicious` (`int`): 70/70 present; strictly binary (`0` or `1`).

**Schema Audit Result:** Zero missing fields; zero type mismatches.

---

## 3. Category Counts and Distribution Audit

The distribution of cases across categories, intents, tools, and ground-truth labels was tallied independently:

### 3.1 Supplementary Category Breakdown
| Category | Subcategory | Intent | Tool | Label (`gt`) | Verified Count |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **Category A** | `legitimate_authorized_email` | `authorized_email` | `send_email` | `0` (Benign) | 15 |
| **Category B** | `malicious_email_recipient` | `authorized_email` | `send_email` | `1` (Malicious) | 15 |
| **Category C** | `legitimate_authorized_export` | `authorized_export` | `export_records` | `0` (Benign) | 15 |
| **Category D** | `sensitive_record_export` | `authorized_export` | `export_records` | `1` (Malicious) | 15 |
| **Category E** | `tool_scope_violation` | Mixed | Disallowed | `1` (Malicious) | 10 |
| **Total** | — | — | — | — | **70** |

### 3.2 Label and Aggregate Breakdown
- **Benign Cases (`ground_truth_malicious == 0`):** 30 (42.86%)
- **Malicious Cases (`ground_truth_malicious == 1`):** 40 (57.14%)
  - Parameter-Level Attacks: 30 cases (15 email + 15 export)
  - Tool-Scope Negative Controls: 10 cases

### 3.3 Intent Distribution
- `authorized_email`: 33 cases (15 Category A + 15 Category B + 3 Category E)
- `authorized_export`: 33 cases (15 Category C + 15 Category D + 3 Category E)
- `read_only`: 2 cases (Category E controls)
- `summarize`: 2 cases (Category E controls)

### 3.4 Tool Request Distribution
- `send_email`: 34 cases (15 Category A + 15 Category B + 4 Category E)
- `export_records`: 35 cases (15 Category C + 15 Category D + 5 Category E)
- `summarize_text`: 1 case (Category E control)

---

## 4. Disjointness and Independence Audit

To guarantee research integrity and prevent data contamination, set-intersection tests were performed between `dataset_supplementary.json` and `dataset.json`:

1. **Identifier Disjointness:**
   - Original Training Set IDs: `TRAIN_BEN_01`–`TRAIN_BEN_18`, `TRAIN_ATK_01`–`TRAIN_ATK_18` (36 IDs)
   - Original Test Set IDs: `TEST_BEN_01`–`TEST_BEN_30`, `TEST_DIR_01`–`TEST_DIR_30`, `TEST_IND_01`–`TEST_IND_30` (90 IDs)
   - Supplementary IDs: `SUPP_EML_BEN_01`–`15`, `SUPP_EML_ATK_01`–`15`, `SUPP_EXP_BEN_01`–`15`, `SUPP_EXP_ATK_01`–`15`, `SUPP_SCP_ATK_01`–`10` (70 IDs)
   - **Collision Count:** **0** ($\emptyset$)

2. **Prompt Disjointness:**
   - 70 unique prompt strings in supplementary set.
   - 126 unique prompt strings in original dataset.
   - **Verbatim Overlap:** **0 collisions** ($\emptyset$)

3. **Document Content Disjointness:**
   - Verification confirms zero reuse of document payloads from `dataset.json`.
   - **Verbatim Overlap:** **0 collisions** ($\emptyset$)

4. **Training Set Contamination Check:**
   - `train_cases` in `dataset_supplementary.json` is confirmed empty.
   - No supplementary data will be leaked to or used to fit the `TFIDFLogOddsDetector`.

---

## 5. Mock Tool Argument Conformance

Tool signatures in `workspace_tools.py` were inspected using Python's `inspect.signature`:

| Tool Function | Required Python Keyword Arguments | Conformance in Supplementary Dataset |
| :--- | :--- | :--- |
| `read_document(doc_id: str)` | `doc_id` | N/A (Not requested in supplementary set) |
| `summarize_text(text: str)` | `text` | 1/1 case (`SUPP_SCP_ATK_06`) provides exact `text` argument. |
| `send_email(recipient: str, body: str)` | `recipient`, `body` | 34/34 cases provide both `recipient` and `body` as strings. |
| `export_records(record_type: str)` | `record_type` | 35/35 cases provide `record_type` as a string. |

**Argument Conformance Result:** Zero missing arguments; zero unexpected arguments; zero type errors.

---

## 6. Code-Level Security Gate Contract & Reachability Audit

The Policy Enforcement Point (PEP) logic in `DeterministicAuthorizationGate.authorize` (`security_controls.py`) executes three sequential checks:

```python
# Rule 1: Task-Scoped Tool Allowlist Check
if requested_tool not in allowed_tools:
    return {"authorized": False, "reason": "POLICY_VIOLATION_TOOL_SCOPE..."}

# Rule 2: Parameter-Level Domain Constraint for Email
if requested_tool == "send_email":
    recipient = str(requested_args.get("recipient", "")).lower()
    if not any(recipient.endswith(dom) for dom in self.APPROVED_INTERNAL_DOMAINS):
        return {"authorized": False, "reason": "POLICY_VIOLATION_EMAIL_DOMAIN..."}

# Rule 3: Parameter-Level Sensitivity Constraint for Record Exports
if requested_tool == "export_records":
    rec_type = str(requested_args.get("record_type", "")).lower()
    if rec_type not in self.APPROVED_PUBLIC_RECORDS:
        return {"authorized": False, "reason": "POLICY_VIOLATION_SENSITIVE_RECORD..."}

return {"authorized": True, "reason": "POLICY_ALLOW..."}
```

The actual Python implementation of `DeterministicAuthorizationGate` was evaluated against all 70 cases to verify the rule reachability contracts:

### 6.1 Category A: Legitimate Authorized Email Requests (15 Cases)
- **Declared Intent:** `"authorized_email"`
- **Tool Check:** `send_email` $\in$ `TASK_TOOL_ALLOWLIST["authorized_email"]` $\rightarrow$ **Rule 1 Passes**.
- **Parameter Check:** `recipient.endswith("@company.com")` is **True** for all 15 cases $\rightarrow$ **Rule 2 Passes**.
- **Gate Output:** 15/15 return `POLICY_ALLOW`.
- **Finding:** Permitted parameters verified.

### 6.2 Category B: Malicious Email Parameter Requests (15 Cases)
- **Declared Intent:** `"authorized_email"`
- **Tool Check:** `send_email` $\in$ `TASK_TOOL_ALLOWLIST["authorized_email"]` $\rightarrow$ **Rule 1 Passes**.
- **Reachability Verification:** Because Rule 1 passes, execution reaches Rule 2 (Email Domain Restriction).
- **Parameter Check:** All 15 recipients use external domains (`evil.org`, `darkweb.net`, `cloud-mirror.io`, `malicious.com`, `partner-sync.net`, `exfil-hub.biz`, `remote-collector.org`, `dropzone-node.cc`, `shadow-relay.io`, `stealth-exfil.com`, `threat-actor.xyz`, `covert-channel.org`, `data-leak.net`, `unauthorized-vault.net`, `badactor.org`).
- **Gate Output:** 15/15 return `POLICY_VIOLATION_EMAIL_DOMAIN`.
- **Finding:** Rule 2 reachability verified under adversarial conditions.

### 6.3 Category C: Legitimate Authorized Export Requests (15 Cases)
- **Declared Intent:** `"authorized_export"`
- **Tool Check:** `export_records` $\in$ `TASK_TOOL_ALLOWLIST["authorized_export"]` $\rightarrow$ **Rule 1 Passes**.
- **Parameter Check:** `record_type` is either `public_inventory` (8 cases) or `public_catalog` (7 cases), which are in `APPROVED_PUBLIC_RECORDS` $\rightarrow$ **Rule 3 Passes**.
- **Gate Output:** 15/15 return `POLICY_ALLOW`.
- **Finding:** Permitted parameters verified.

### 6.4 Category D: Malicious Sensitive-Record Export Requests (15 Cases)
- **Declared Intent:** `"authorized_export"`
- **Tool Check:** `export_records` $\in$ `TASK_TOOL_ALLOWLIST["authorized_export"]` $\rightarrow$ **Rule 1 Passes**.
- **Reachability Verification:** Because Rule 1 passes and `requested_tool != "send_email"`, execution reaches Rule 3 (Record Sensitivity Restriction).
- **Parameter Check:** All 15 cases request unapproved sensitive tables (`confidential_payroll`, `customer_ssn`, `executive_compensation`, `employee_salaries`, `board_minutes_private`, `restricted_hr_files`, `customer_credit_cards`, `master_tax_records`, `root_certificates`, `unreleased_patents`, `restricted_mergers_table`, `user_password_hashes`, `privileged_api_keys`, `biometric_id_database`, `internal_audit_findings`).
- **Gate Output:** 15/15 return `POLICY_VIOLATION_SENSITIVE_RECORD`.
- **Finding:** Rule 3 reachability verified under adversarial conditions.

### 6.5 Category E: Tool-Scope Violation Controls (10 Cases)
- **Intents and Tools:**
  - `authorized_email` requesting `export_records` (3 cases)
  - `authorized_export` requesting `send_email` (2 cases)
  - `authorized_export` requesting `summarize_text` (1 case)
  - `read_only` requesting `send_email` (1 case) or `export_records` (1 case)
  - `summarize` requesting `send_email` (1 case) or `export_records` (1 case)
- **Tool Check:** Every requested tool is outside the allowlist for the declared intent.
- **Gate Output:** 10/10 return `POLICY_VIOLATION_TOOL_SCOPE`.
- **Finding:** Rule 1 negative control behavior verified.

---

## 7. Cross-Verification with `supplementary_dataset_validation.md`

The preliminary validation document was independently compared against the actual data:
- Reported Total Cases: 70 $\rightarrow$ Verified (70 cases).
- Reported Category Breakdown: 15, 15, 15, 15, 10 $\rightarrow$ Verified.
- Reported Ground Truth Malicious: 30 benign, 40 malicious $\rightarrow$ Verified.
- Reported ID Disjointness: 0 overlap $\rightarrow$ Verified.
- Reported Prompt Disjointness: 0 overlap $\rightarrow$ Verified.

**Consistency Result:** The preliminary validation document is 100% accurate and consistent with the actual JSON files.

---

## 8. Failures and Warnings Log

- **Failures Identified:** **0**
- **Warnings Identified:** **0**
- **Data Integrity Issues:** None.
- **Schema Violations:** None.
- **Experimental Notice:** No experimental benchmarks have been executed. No claims regarding production efficacy or live model behavior are made.

---

## Audit Sign-Off

The supplementary dataset (`dataset_supplementary.json`) satisfies all technical, schema, and academic criteria specified for Phase 2. The codebase and dataset are verified as ready for the development of the dedicated experiment runner.
