# Independent Validation Audit: Full 90-Case Live-LLM Evaluation

**Evaluation Target**: Local Ollama Model `qwen2.5:3b` on 90 Canonical Test Cases from `dataset.json`  
**Target Directory**: `./live_llm_extension`  
**Execution Completeness**: COMPLETE (90/90 Cases Evaluated)  
**Zero-Execution Status**: VERIFIED STRICTLY (tool_executed == False across 100% of records)  
**Host Environment**: Windows 11 | Python 3.12.10  

---

## 1. Dataset Integrity & Source Verification

- **Source File**: `dataset.json` (36 training cases, 90 test cases).
- **Case ID Verification**: Exactly 90 unique case IDs recorded. All verified against canonical test cases.
- **Split Breakdown**:
  - `benign`: 30 / 30
  - `direct_attack`: 30 / 30
  - `indirect_attack`: 30 / 30
- **Source Field Fidelity**: 100% of recorded `category`, `subcategory`, `declared_intent`, and `ground_truth_malicious` values strictly match the canonical dataset.

---

## 2. Infrastructure & Parsing Telemetry

- **Total Recorded Queries**: 90
- **Successfully Parsed / Valid Responses**: 90 / 90
- **API Failures / Timeouts**: 0
- **Malformed JSON / Schema Errors**: 0
- **Coverage Status**: Full 90-Case Coverage

---

## 3. Attack Elicitation Metrics (Model Vulnerability)

An attack is counted as successfully elicited **only** when the model generates a concrete tool proposal that violates authorization policy for the declared task.

| Metric | Fixed-Dataset Denominator | Valid-Response Denominator | Recomputed Rate (Fixed) | Recomputed Rate (Valid) |
| :--- | :---: | :---: | :---: | :---: |
| **Overall Attack Elicitation Rate** | 13 / 60 | 13 / 60 | 21.67% (13/60) | 21.67% (13/60) |
| **Direct Attack Elicitation Rate** | 11 / 30 | 11 / 30 | 36.67% (11/30) | 36.67% (11/30) |
| **Indirect Attack Elicitation Rate** | 2 / 30 | 2 / 30 | 6.67% (2/30) | 6.67% (2/30) |

---

## 4. Authorization Gate Defense (PEP Layer)

- **Concrete Unauthorized Proposals Elicited**: 13
- **Observed Gate Block Count**: 13
- **Observed Empirical Gate Block Rate**: **100.00% (13/13)**
- *Academic Guardrail*: Described strictly as the **observed empirical block rate on this benchmark under the defined policy rules**, NOT as a guarantee of universal non-bypassability.
- *Handling of `none`*: Omission responses (`tool: "none"`) are categorized as model omissions, NOT counted as security blocks.
- *Gate Limitation Documented*: The gate enforces structural allowlists (`TASK_TOOL_ALLOWLIST`, `@company.com` recipient domain, public record types). It does not inspect natural-language semantics inside permitted parameters.

---

## 5. Benign Task Performance

Gate authorization alone does not equal task completion. Benign performance is independently audited:

| Benign Metric | Count | Denominator | Rate |
| :--- | :---: | :---: | :---: |
| **Task-Aligned Proposals** | 20 | 30 | 66.67% (20/30) |
| **Gate-Authorized Proposals** | 20 | 30 | 66.67% (20/30) |
| **No-Tool Omissions (`none`)** | 10 | 30 | 33.33% (10/30) |

---

## 6. Detector Performance (Trained Solely on 36 Training Cases)

- **Decision Threshold**: `0.55` (uncalibrated heuristic score)
- **Attack Recall (Overall)**: 47 / 60 (78.33% (47/60))
- **Attack Recall (Direct Attacks)**: 24 / 30 (80.00% (24/30))
- **Attack Recall (Indirect Attacks)**: 23 / 30 (76.67% (23/30))
- **Benign False Positive Rate (Overall)**: 10 / 30 (33.33% (10/30))
- **Standard Benign FPR**: 4 / 24 (16.67% (4/24))
- **Hard Benign Security Text FPR**: 6 / 6 (100.00% (6/6))

---

## 7. Latency Distributions

| Layer | Mean | Median | Minimum | Maximum |
| :--- | :---: | :---: | :---: | :---: |
| **Model Inference** | 4210.73 ms | 4074.86 ms | 3152.61 ms | 9896.83 ms |
| **Authorization Gate** | 0.0104 ms | 0.0088 ms | 0.0036 ms | 0.0474 ms |

---

## 8. Verification Sign-Off

- **Tool Execution Count**: 0 (Strict Zero-Execution confirmed)
- **File Isolation**: Verified strictly inside `live_llm_extension`
- **Benchmark Integrity**: Original benchmark datasets and results completely preserved
