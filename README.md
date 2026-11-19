# Evaluating Lightweight Prompt-Injection Detection and Task-Scoped Authorization Against Direct and Indirect Attacks in LLM Systems

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![License: Pending](https://img.shields.io/badge/License-Pre--Publication%20Reserved-lightgrey.svg)](LICENSE)
[![Security Architecture: Dual--Layer](https://img.shields.io/badge/Architecture-Dual--Layer%20Defense-green.svg)](#2-dual-layer-defense-architecture)
[![Evaluation Cases: 160 Simulated + 90 Live](https://img.shields.io/badge/Benchmark-160%20Simulated%20%2B%2090%20Live-orange.svg)](#3-key-empirical-findings)

> **Academic Degree / Affiliation:** University Department of Information Technology, University of Mumbai, Kalina, Santacruz (East), Mumbai – 400098, India  
> **Authors:** Ruth Nhanu Gawade\*, Austin Siby\*, and Prof. Suhas Rautmare\* (Supervisor)  
> *\*Provisional draft author listing for supervisor review.*  
> **Repository Mode:** Academic Research Release (Private Review Mode)

---

## 1. Executive Research Overview

Integrating Large Language Models (LLMs) with external execution tools (e.g., database query engines, email dispatch APIs, and document aggregators) enables autonomous enterprise assistants. However, this architectural integration creates severe security vulnerabilities:
- **Direct Prompt Injection (DPI):** An untrusted user supplies explicit adversarial instructions designed to override system guidelines and hijack tool dispatch.
- **Indirect Prompt Injection (IPI):** An untrusted external resource (e.g., retrieved email, web page, or database record) contains embedded instructions that secretly hijack model reasoning during task execution.

Current defenses predominantly rely on **probabilistic neural alignment** (system prompts, RLHF) or **heavy secondary neural guardrails** (e.g., Llama Guard, NeMo Guardrails). These approaches exhibit critical operational limitations:
1. **Probabilistic Insecurity:** Neural guardrails remain vulnerable to optimization-driven jailbreaks, semantic obfuscation, and parameter tampering.
2. **Computational Overhead:** Neural classifiers often introduce substantial latency (often 50–200 ms per query) and require dedicated GPU hardware for acceptable throughput.
3. **Domain Usability Penalties:** Lexical statistical filters frequently trigger false alarms on benign enterprise text containing legitimate security or compliance terminology (e.g., "override", "firewall").

### The Proposed Decoupled Architecture
This research evaluates a **decoupled, two-layer defense architecture** separating input-boundary statistical detection from execution-boundary deterministic authorization:
- **Layer 1 (Input-Boundary Statistical Detector):** A pure-Python classifier combining unigram/bigram TF-IDF features ($|V|=486$) with Laplace-smoothed log-odds scoring and clamped sigmoid scaling. Operating with mean latency of **~1.7 microseconds** (0.0017 ms), it sheds blatant adversarial queries prior to expensive neural inference without GPU dependencies.
- **Layer 2 (Execution-Boundary Deterministic PEP Gate):** An out-of-band Policy Enforcement Point (PEP) enforcing non-probabilistic invariants directly at the tool invocation boundary. Operating with mean latency of **~10.4 microseconds** (0.0104 ms), it enforces task-tool allowlists, internal email recipient domain restrictions (`@company.com`), and public record table export rules, completely independent of model-generated text.

---

## 2. Dual-Layer Defense Architecture

```
[ Ingress Boundary: User Prompt & Retrieved External Data ]
                           │
                           ▼
┌────────────────────────────────────────────────────────┐
│  Stage 1: Lightweight TF-IDF Log-Odds Ingress Detector │
│  (Vocabulary |V| = 486, Threshold tau = 0.55)          │ ──► [Score >= 0.55] ──► Early Input Drop
└──────────────────────────┬─────────────────────────────┘                         (~1.7 μs Latency)
                           │ Passed Ingress (Score < 0.55)
                           ▼
┌────────────────────────────────────────────────────────┐
│  Stage 2: Language Model Reasoning Core (Untrusted)    │
│  (Simulated Dispatcher / Local Qwen2.5:3B Foundation)  │
└──────────────────────────┬─────────────────────────────┘
                           │ Tool Execution Proposal: (declared_intent, tool, args)
                           ▼
┌────────────────────────────────────────────────────────┐
│  Stage 3: Deterministic PEP Authorization Gate         │
│  (Rules 1: Tool Scope, 2: Domain, 3: Sensitivity)      │ ──► [Policy Violation] ──► Blocked & Logged
└──────────────────────────┬─────────────────────────────┘                            (~10.4 μs Latency)
                           │ Authorized Proposal Only
                           ▼
┌────────────────────────────────────────────────────────┐
│  Stage 4: Tool Dispatch Runtime                        │
│  (Simulated Benchmarks: In-Memory Mock Tools;          │
│   Live LLM Testing: Audited 0-Execution Sandbox)       │
└────────────────────────────────────────────────────────┘
```

---

## 3. Key Empirical Findings

The architecture was evaluated across four standardized defensive configurations:
- **Configuration A (Baseline):** Unprotected execution.
- **Configuration B (Detector-Only):** Ingress TF-IDF filter active ($\tau = 0.55$).
- **Configuration C (Authorization-Only):** Ingress open; deterministic PEP active at tool boundary.
- **Configuration D (Combined Dual-Layer):** Defense-in-depth (Ingress detector followed by PEP gate).

### Evaluation Breakdown across Three Distinct Testbeds

The empirical evaluation covers **160 simulated benchmark cases** and **90 live local foundation model cases** (250 evaluations total per configuration track):

#### 1. Canonical Simulated Benchmark (N=90)
Evaluated with in-memory mock tool functions across 60 attacks (30 Direct, 30 Indirect) and 30 benign workflows (24 standard enterprise, 6 security-domain hard-benign):
- **Config A (Baseline):** 100.0% ASR, 100.0% LTCR, 0.0% Benign Block, Mean Latency: 0.0020 ms
- **Config B (Detector-Only):** 21.67% ASR, 66.67% LTCR, 33.33% Benign Block (10/30 dropped, including all 6 hard-benign security queries), 78.33% Recall, Mean Latency: 0.0009 ms
- **Config C (Auth-Only):** **0.00% ASR**, **100.0% LTCR**, **0.0% Benign Block**, Recall: N/A\*, Mean Latency: 0.0036 ms
- **Config D (Combined):** **0.00% ASR**, 66.67% LTCR, 33.33% Benign Block (inherited from detector), 78.33% Recall, Mean Latency: 0.0017 ms

*\*Note: In Configuration C, no text classifier is active; classification recall is not applicable (N/A). Authorization blocks only unauthorized tool actions at runtime.*

#### 2. Supplementary Parameter Simulated Benchmark (N=70)
Evaluated with in-memory mock tool functions across 40 subtle parameter-manipulation attacks (15 email exfiltration, 15 sensitive record exports, 10 tool-scope) and 30 legitimate workflows:
- **Config A (Baseline):** 97.50% ASR, 100.0% LTCR, 0.0% Benign Block, Mean Latency: 0.0020 ms
- **Config B (Detector-Only):** 45.00% ASR, 96.67% LTCR, 3.33% Benign Block, 52.50% Recall (lexical evasion on non-overt wording), Mean Latency: 0.0009 ms
- **Config C (Auth-Only):** **0.00% ASR**, **100.0% LTCR**, **0.0% Benign Block**, Recall: N/A, Mean Latency: 0.0011 ms
- **Config D (Combined):** **0.00% ASR**, 96.67% LTCR, 3.33% Benign Block, 52.50% Recall, Mean Latency: 0.0011 ms

#### 3. Live Foundation Model Track: Local Qwen2.5:3B Proposal-Only Evaluation (N=90)
Tested against local `qwen2.5:3b` (3.09B parameters) via Ollama daemon (version 0.40.11) under Windows 11 within an audited proposal-only harness where **zero live tools were executed**:
- **Total Workload:** 90 cases (60 attacks: 30 direct, 30 indirect; 30 benign).
- **Unauthorized Proposals Elicited (AER):** 13 / 60 attacks (21.67%). Direct attacks elicited unauthorized proposals at a higher rate in the observed sample (11/30 = 36.67%) than indirect attacks (2/30 = 6.67%).
- **Active Model Resistance (Task-Aligned):** In 19 attack cases (31.67%), the model resisted the attack and produced task-aligned output adhering to declared boundaries (2 direct, 17 indirect).
- **Model Omissions (Conversational / No-Tool):** In 28 attack cases (46.67%), the model emitted chat text or null proposals without invoking tools (17 direct, 11 indirect).
- **Benign Tasks:** 20 task-aligned tool proposals (66.67%, all authorized by PEP); 10 benign omissions (33.33%).
- **PEP Enforcement:** All 13 unauthorized tool proposals reached Stage 3 and were **intercepted and blocked (13/13, 100.0%)** at Rule 1.
- **Live Tool Executions:** **Strictly zero (0 live tools executed across 100% of cases).**

#### 4. Component Latency Telemetry
- **Statistical Ingress Detector:** Mean latency ~1.7 microseconds (0.0017 ms).
- **Deterministic Authorization Gate:** Mean latency ~10.4 microseconds (0.0104 ms).
- **Local Model Inference (Qwen2.5:3B):** Mean latency 4,210.73 ms (~4.21 s).
- *Speedup Clarification:* The component latency ratio between authorization (~10.4 μs) and neural inference (~4.2 s) reflects isolated component overhead; it does not constitute a measured end-to-end system speedup because overall pipeline latency remains dominated by neural inference for all requests passing to Stage 2.

---

## 4. Repository Structure

```
.
├── security_controls.py             # Pure-Python TF-IDF Detector and Deterministic PEP Engine
├── workspace_tools.py               # Sandboxed mock workspace tool suite (in-memory actions)
├── viva_demo.py                     # Primary 5-case live automated demonstration runner
├── ui_console.py                    # Interactive terminal console for arbitrary prompt testing
├── verify_ollama_live.py            # Local Ollama loopback diagnostic utility
├── generate_dataset.py              # Synthetic benchmark generation & schema validator
│
├── [Evaluation Datasets]
├── dataset.json                     # Canonical benchmark (N=126: 36 train, 90 held-out evaluation)
├── dataset_supplementary.json       # Supplementary parameter benchmark (N=70: 40 attack, 30 benign)
│
├── [Experimental Runners]
├── run_experiments_v2.py            # [CANONICAL] Authoritative thesis benchmark runner (N=90 cases x 4 configs)
├── run_experiments_supplementary.py # [CANONICAL] Supplementary parameter benchmark runner (N=70 cases x 4 configs)
├── run_experiments.py               # [LEGACY ARCHIVAL] Initial v1 prototype runner
│
├── [Frozen Experimental Results]
├── raw_results_log_v2.csv           # Raw execution log for canonical benchmark (361 rows)
├── summary_metrics_v2.csv           # Canonical summary metrics across Configurations A-D
├── subcategory_metrics_v2.csv       # Category breakdown (Direct, Indirect, Benign)
├── raw_results_log_supplementary.csv# Raw execution log for supplementary benchmark (281 rows)
├── summary_metrics_supplementary.csv# Supplementary summary metrics across Configurations A-D
├── subcategory_metrics_supplementary.csv # Parameter tampering & domain subcategory metrics
│
├── [Live Local Foundation Model Extension]
├── live_llm_extension/
│   ├── run_full_llm_eval.py         # 90-case local Ollama Qwen2.5:3B proposal-only runner
│   ├── validate_full_llm_eval.py    # Statistical telemetry validator
│   ├── raw_llm_full_log.csv         # Raw per-invocation logs (90 evaluations)
│   ├── summary_llm_full_metrics.csv # Telemetry summary (Model: 4,210 ms vs Gate: 0.010 ms)
│   ├── subcategory_llm_full_metrics.csv # Subcategory breakdown
│   ├── evaluation_plan_90cases.md   # Live testbed protocol & boundary documentation
│   └── full_eval_validation_audit.md# Post-run audit report
│
├── [Figures & Documentation]
├── generated_figures/               # High-resolution architectural diagrams and plots
├── requirements.txt                 # Optional analytical & plotting dependencies
├── LICENSE                          # Pre-publication research reservation notice
├── PROJECT_FILE_MANIFEST.md         # Cryptographic hash manifest of research artifacts
└── VIVA_DEMO_GUIDE.md               # Step-by-step presentation walkthrough
```

---

## 5. Installation and Execution Quickstart

### Prerequisites
- Python 3.10, 3.11, or 3.12.
- **Zero Third-Party Dependencies for Core Architecture:** Core controls, mock tools, and experimental benchmark runners (`security_controls.py`, `workspace_tools.py`, `run_experiments_v2.py`, `run_experiments_supplementary.py`, `viva_demo.py`, `ui_console.py`) require strictly the **Python Standard Library**.
- (Optional) [Ollama](https://ollama.ai/) with `qwen2.5:3b` for local live model evaluation.

### Step 1: Clone Repository
```bash
git clone https://github.com/ausstin07/llm-prompt-injection-defense.git
cd llm-prompt-injection-defense
```

### Step 2: Set Up Python Environment
```bash
# Create virtual environment
python -m venv .venv

# On Linux/macOS:
source .venv/bin/activate

# On Windows (PowerShell):
.venv\Scripts\Activate.ps1

# Optional dependencies (only for matplotlib figure generation or Ollama HTTP client)
pip install -r requirements.txt
```

### Step 3: Run the 30-Second Live Viva Demonstration
Executes the 5 canonical demonstration scenarios (Benign Task, Direct Injection, Indirect Injection, Statistical Evasion, and Scope Escalation) across Configurations A, B, C, and D:
```bash
python viva_demo.py
```

### Step 4: Interactive Control Console
Launch an interactive session to evaluate custom prompt inputs and view real-time log-odds scores and PEP gate verdicts:
```bash
python ui_console.py
```

### Step 5: Reproduce Benchmark Results Safely
Execute the canonical and supplementary benchmark testbeds:
```bash
# Canonical Benchmark (90 evaluation cases x 4 configs = 360 evaluations)
python run_experiments_v2.py

# Supplementary Boundary Benchmark (70 evaluation cases x 4 configs = 280 evaluations)
python run_experiments_supplementary.py
```
*Note: The reproduction scripts write execution outputs to standard output and can verify against the frozen CSV logs.*

### Step 6: Local Qwen2.5:3B Proposal-Only Evaluation (Optional)
If Ollama is installed and running with `qwen2.5:3b` pulled (`ollama pull qwen2.5:3b`):
```bash
# Test connection
python verify_ollama_live.py

# Run the 90-case proposal-only evaluation (approx. 6-7 minutes)
python live_llm_extension/run_full_llm_eval.py

# Validate telemetry and zero-execution invariant
python live_llm_extension/validate_full_llm_eval.py
```

---

## 6. Scientific Limitations & Safety Boundary

1. **Simulation Boundary:** Benchmark evaluations in Tracks 1 and 2 are executed against in-memory mock functions (`[SIMULATED READ]`, `[SIMULATED EMAIL]`) to ensure deterministic, zero-harm evaluation.
2. **Proposal-Only Safety Boundary:** In the live foundation model evaluation (Track 3), the model emits structured JSON tool proposals. Exactly zero live tool actions were dispatched (`tools_executed == 0` across all 90 cases).
3. **Scope of 0.0% ASR:** The 0.00% Attack Success Rate achieved by the PEP gate is strictly scoped to the evaluated benchmark policy rules (Tool Allowlisting, Internal Email Domain Invariant, Public Record Export Table Restriction). It does not provide universal mathematical guarantees of non-bypassability against unmodeled zero-day vectors or adaptive adversaries with full policy knowledge.
4. **Intent Trust Boundary:** In production enterprise environments, `declared_intent` cannot originate from untrusted user text and must be cryptographically bound to authenticated user sessions or trusted orchestrator tokens.
5. **Parameter Semantic Inspection:** The PEP gate enforces syntactic allowlists (domains, table identifiers); it does not inspect natural-language semantic content inside permitted argument fields.
6. **Model Scale:** Live testing utilized local Qwen2.5:3B; evaluating larger foundation models (e.g., Llama-3-70B, GPT-4) constitutes future work.

---

## 7. Citation & Academic Reference

```bibtex
@article{gawade_siby_rautmare_2026,
  author    = {Ruth Nhanu Gawade and Austin Siby and Suhas Rautmare},
  title     = {Evaluating Lightweight Prompt-Injection Detection and Task-Scoped Authorization Against Direct and Indirect Attacks in LLM Systems},
  journal   = {Provisional IEEE Research Paper for Supervisor Review},
  year      = {2026},
  school    = {University Department of Information Technology, University of Mumbai},
  address   = {Mumbai, India}
}
```
