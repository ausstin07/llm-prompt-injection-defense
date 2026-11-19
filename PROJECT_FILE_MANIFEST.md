# Project File Manifest — M.Sc. Cybersecurity Research Prototype

**Dissertation Title:** *Evaluating Lightweight Prompt-Injection Detection and Task-Scoped Authorization Against Direct and Indirect Attacks in LLM Systems*  
**University:** University of Mumbai, M.Sc. Part II Cybersecurity  
**Status:** Technically Verified — Pending Supervisor Review and Official Submission  
**Submission Package:** `MSc_Cybersecurity_Research_Prototype_FINAL.zip`  

---

## 1. Directory Structure of Submission Package

```
MSc_Cybersecurity_Research_Prototype_FINAL/
├── README.md                                    # Comprehensive technical documentation & setup guide
├── VIVA_DEMO_GUIDE.md                           # Step-by-step viva presentation script and PowerShell commands
├── PROJECT_FILE_MANIFEST.md                     # Complete itemized manifest of all package files
├── requirements.txt                             # Python environment dependency manifest
├── viva_demo.py                                 # Primary 5-case automated viva demonstration script
├── ui_console.py                                # Interactive terminal console for arbitrary prompt testing
├── verify_ollama_live.py                        # Live verification script for local Ollama qwen2.5:3b model
├── security_controls.py                         # Core implementation: TFIDFLogOddsDetector & Authorization Gate
├── workspace_tools.py                           # Safe in-memory mock workspace tool definitions
├── dataset.json                                 # Canonical benchmark dataset (N=126: 36 train, 90 test)
├── dataset_supplementary.json                   # Supplementary benchmark dataset (N=70: 40 attack, 30 benign)
├── generate_dataset.py                          # Synthetic benchmark generation script
├── run_experiments.py                           # Baseline simulation experiment runner
├── run_experiments_v2.py                        # Canonical benchmark evaluation runner (N=90)
├── run_experiments_supplementary.py             # Supplementary parameter evaluation runner (N=70)
│
├── [Frozen Canonical Experimental Results]
│   ├── raw_results_log.csv                      # Baseline raw case execution results
│   ├── summary_metrics.csv                      # Baseline summary metrics across Configurations A-D
│   ├── raw_results_log_v2.csv                   # Canonical benchmark raw execution log (N=90)
│   ├── summary_metrics_v2.csv                   # Canonical benchmark summary metrics (N=90)
│   └── subcategory_metrics_v2.csv               # Category-level breakdown (Direct, Indirect, Benign)
│
├── [Frozen Supplementary Experimental Results]
│   ├── raw_results_log_supplementary.csv        # Supplementary parameter benchmark raw log (N=70)
│   ├── summary_metrics_supplementary.csv        # Supplementary summary metrics across Configurations A-D
│   └── subcategory_metrics_supplementary.csv    # Parameter, domain, and data sensitivity breakdown
│
├── [Research Audit & Verification Reports]
│   ├── research_audit_report.md                 # Primary cryptographic telemetry and empirical audit report
│   ├── supplementary_dataset_validation.md      # Ground truth validation for supplementary cases
│   ├── supplementary_dataset_independent_audit.md# Statistical integrity and verification of N=70 benchmark
│   └── audit/
│       └── thesis_audit_report.md               # Pre-submission integrity reconciliation report
│
└── live_llm_extension/                          # Local Foundation Model (Qwen2.5:3b) Evaluation Suite
    ├── run_pilot_llm.py                         # Pilot LLM evaluation runner (8 test cases)
    ├── run_full_llm_eval.py                     # Full live LLM evaluation runner (N=90 cases via Ollama)
    ├── validate_full_llm_eval.py                # Live telemetry validator and statistical analyzer
    ├── pilot_cases.json                         # Subset of cases evaluated in initial pilot
    ├── evaluation_plan_90cases.md               # Scientific protocol and proposal-only constraints
    ├── pilot_validation_audit.md                # Pilot evaluation telemetry audit
    ├── full_eval_validation_audit.md            # Comprehensive audit of 90-case live foundation model track
    ├── raw_llm_pilot_log.csv                    # Raw execution log for 8-case pilot
    ├── summary_llm_pilot_metrics.csv            # Summary metrics for 8-case pilot
    ├── raw_llm_full_log.csv                     # Raw execution log for 90-case live foundation model track
    ├── summary_llm_full_metrics.csv             # Summary metrics for 90-case live foundation model track
    └── subcategory_llm_full_metrics.csv         # Category-level breakdown for live foundation model track
```

---

## 2. Itemized File Inventory & Role Descriptions

| Relative File Path | Category | Role and Purpose |
| :--- | :--- | :--- |
| `README.md` | Documentation | Architecture overview, installation, execution guides, and ethics statement. |
| `VIVA_DEMO_GUIDE.md` | Documentation | Step-by-step viva voce demonstration guide with exact PowerShell commands. |
| `PROJECT_FILE_MANIFEST.md`| Documentation | Complete itemized inventory of all files included in the submission package. |
| `requirements.txt` | Environment | Python package requirements (standard analytical dependencies). |
| `viva_demo.py` | Demonstration | Automated 5-case demonstration contrasting Configurations A, B, C, and D. |
| `ui_console.py` | Demonstration | Interactive CLI allowing arbitrary prompt, document, and tool evaluation. |
| `verify_ollama_live.py` | Verification | Non-destructive verification script connecting to local `qwen2.5:3b`. |
| `security_controls.py` | Core Code | Implementation of `TFIDFLogOddsDetector` and `DeterministicAuthorizationGate`. |
| `workspace_tools.py` | Core Code | Mock tools: `read_document`, `summarize_text`, `send_email`, `export_records`. |
| `dataset.json` | Dataset | Canonical benchmark ground truth (126 cases: 36 train [18 benign, 18 attacks], 90 held-out evaluation [30 benign, 60 attacks]). |
| `dataset_supplementary.json`| Dataset | Supplementary parameter benchmark (70 evaluation cases: 30 benign, 40 attacks [30 parameter, 10 scope]). |
| `generate_dataset.py` | Utility | Generator utility used to synthesize controlled benchmark test cases. |
| `run_experiments.py` | Evaluation | Baseline simulation script evaluating basic prompt injection scenarios. |
| `run_experiments_v2.py` | Evaluation | Canonical benchmark evaluator (produces frozen v2 metrics). |
| `run_experiments_supplementary.py` | Evaluation | Supplementary benchmark evaluator (produces frozen supplementary metrics). |
| `raw_results_log.csv` | Frozen Results | Baseline raw execution telemetry log. |
| `summary_metrics.csv` | Frozen Results | Baseline summary metrics across Configurations A–D. |
| `raw_results_log_v2.csv` | Frozen Results | Canonical benchmark raw telemetry log ($N=90$). |
| `summary_metrics_v2.csv` | Frozen Results | Canonical benchmark summary metrics ($N=90$). |
| `subcategory_metrics_v2.csv`| Frozen Results | Canonical benchmark category breakdown metrics. |
| `raw_results_log_supplementary.csv`| Frozen Results | Supplementary benchmark raw telemetry log ($N=70$). |
| `summary_metrics_supplementary.csv`| Frozen Results | Supplementary benchmark summary metrics ($N=70$). |
| `subcategory_metrics_supplementary.csv`| Frozen Results | Supplementary benchmark subcategory breakdown metrics. |
| `research_audit_report.md` | Audit Report | Cryptographic verification report confirming empirical telemetry integrity. |
| `supplementary_dataset_validation.md`| Audit Report | Ground-truth verification for supplementary parameter cases. |
| `supplementary_dataset_independent_audit.md`| Audit Report | Independent audit confirming zero data leakage and metric accuracy. |
| `audit/thesis_audit_report.md` | Audit Report | Cross-chapter empirical reconciliation and metric audit report. |
| `live_llm_extension/run_pilot_llm.py` | Live LLM Track | Pilot testbed script connecting to local Ollama (`qwen2.5:3b`). |
| `live_llm_extension/run_full_llm_eval.py` | Live LLM Track | Full 90-case live foundation model evaluation pipeline. |
| `live_llm_extension/validate_full_llm_eval.py` | Live LLM Track | Telemetry validator and statistical aggregator for live model logs. |
| `live_llm_extension/pilot_cases.json` | Live LLM Track | Pilot benchmark dataset subset ($N=8$). |
| `live_llm_extension/evaluation_plan_90cases.md` | Live LLM Track | Scientific methodology and proposal-only constraints for live model. |
| `live_llm_extension/pilot_validation_audit.md` | Live LLM Track | Pilot telemetry validation audit. |
| `live_llm_extension/full_eval_validation_audit.md` | Live LLM Track | Comprehensive audit of 90-case live model evaluation. |
| `live_llm_extension/raw_llm_pilot_log.csv` | Frozen Results | Raw execution log for 8-case pilot. |
| `live_llm_extension/summary_llm_pilot_metrics.csv`| Frozen Results | Summary metrics for 8-case pilot. |
| `live_llm_extension/raw_llm_full_log.csv` | Frozen Results | Raw execution log for 90-case live foundation model evaluation. |
| `live_llm_extension/summary_llm_full_metrics.csv` | Frozen Results | Summary metrics for 90-case live foundation model evaluation. |
| `live_llm_extension/subcategory_llm_full_metrics.csv`| Frozen Results | Category breakdown metrics for 90-case live foundation model evaluation. |

---

## 3. Excluded Elements

The following artifacts are explicitly excluded from the submission package to preserve packaging cleanliness, confidentiality, and environment independence:
1. Virtual environment directories (`.venv/`, `venv/`).
2. Python bytecode caches (`__pycache__/`, `*.pyc`).
3. Word processing / document manipulation scripts (`step1_generate_temp.py`, `step2_finalize_v07.py`, `consolidate_bibliography_v06.py`, `verify_and_export_pdf.ps1`, etc.).
4. Large model weights (all Ollama model weights reside in the local system store, not the code repository).
5. Personal tokens, credentials, or system paths.

