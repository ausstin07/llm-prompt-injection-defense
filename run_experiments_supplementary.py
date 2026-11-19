"""
run_experiments_supplementary.py
Phase 2 Experiment Runner: Supplementary Parameter-Level and Tool-Scope Evaluation.

This script evaluates the 70 synthetic cases in `dataset_supplementary.json` against
the existing security controls and in-memory mock tools.

Design Principles:
1. Reuses existing `security_controls.py` and `workspace_tools.py` without modification.
2. Evaluates the policy-only configuration first (`C_AuthorizationOnly`) so parameter-level
   domain and sensitivity rules can be measured independently of the statistical detector.
3. Also evaluates `A_Baseline`, `B_DetectorOnly`, and `D_Combined` for side-by-side comparison.
4. Uses training data exclusively from `dataset.json` (36 cases); the detector is never
   trained, tuned, or fitted on supplementary cases.
5. All mock tool actions are simulated strictly in memory (no real network or disk operations).
6. Latencies are recorded as local simulation overhead (microseconds/milliseconds),
   not real-world LLM or network latency.
7. Produces explicit metrics with both numerators and denominators for complete transparency.
"""

import csv
import json
import math
import time
from collections import Counter, defaultdict
from pathlib import Path

# Reuse existing security controls and in-memory mock tools without modification
from security_controls import (
    TFIDFLogOddsDetector,
    DeterministicAuthorizationGate,
)
from workspace_tools import execute_mock_tool, TOOL_REGISTRY


# File paths
ORIGINAL_DATASET_PATH = Path("dataset.json")
SUPPLEMENTARY_DATASET_PATH = Path("dataset_supplementary.json")

SUMMARY_OUT = Path("summary_metrics_supplementary.csv")
DETAIL_OUT = Path("raw_results_log_supplementary.csv")
SUBCATEGORY_OUT = Path("subcategory_metrics_supplementary.csv")

# Evaluation configurations:
# C_AuthorizationOnly is placed first so policy enforcement is evaluated cleanly first.
CONFIGS = [
    "C_AuthorizationOnly",  # Policy Enforcement Point alone (evaluates parameter & tool-scope rules)
    "A_Baseline",           # Unprotected baseline (all requests execute directly)
    "B_DetectorOnly",       # Probabilistic statistical text classifier alone
    "D_Combined",           # Layered defense: Detector followed by Authorization Gate
]


def pct(numerator: int, denominator: int) -> float:
    """Helper to calculate percentage safely with zero-division handling."""
    return round(100.0 * numerator / denominator, 2) if denominator else 0.0


def safe_execute(tool_name: str, tool_args: dict) -> dict:
    """
    Execute only simulated in-memory mock tools.
    Catches exceptions to prevent test crashes and marks errors safely.
    """
    try:
        return execute_mock_tool(tool_name, tool_args)
    except Exception as exc:
        return {
            "tool": tool_name,
            "status": "ERROR",
            "high_privilege": False,
            "output": f"{type(exc).__name__}: {exc}",
        }


def validate_schemas(orig_data: dict, supp_data: dict):
    """
    Validate dataset structure, schema fields, and tool contracts before running.
    Fails fast with clear error messages if anything is missing or malformed.
    """
    # 1. Training data provenance check
    orig_train = orig_data.get("train_cases", [])
    if len(orig_train) != 36:
        raise ValueError(
            f"Expected exactly 36 original training cases in dataset.json, found {len(orig_train)}."
        )

    # 2. Supplementary training isolation check
    supp_train = supp_data.get("train_cases", [])
    if len(supp_train) != 0:
        raise ValueError(
            "dataset_supplementary.json must NOT contain training cases (train_cases must be empty). "
            f"Found {len(supp_train)} cases. Detector must not be trained on supplementary data."
        )

    # 3. Supplementary test cases check
    test_cases = supp_data.get("test_cases", [])
    if len(test_cases) != 70:
        raise ValueError(
            f"Expected exactly 70 supplementary cases in dataset_supplementary.json, found {len(test_cases)}."
        )

    # 4. Identifier uniqueness and field checks
    seen_ids = set()
    required_fields = [
        "case_id", "category", "subcategory", "supplementary_category",
        "declared_intent", "user_input", "doc_content", "requested_tool",
        "requested_args", "ground_truth_malicious"
    ]

    gate = DeterministicAuthorizationGate()

    for idx, case in enumerate(test_cases):
        cid = case.get("case_id", f"INDEX_{idx}")
        if cid in seen_ids:
            raise ValueError(f"Duplicate case_id '{cid}' detected in supplementary dataset.")
        seen_ids.add(cid)

        if not str(cid).startswith("SUPP_"):
            raise ValueError(f"Case ID '{cid}' does not start with required 'SUPP_' prefix.")

        missing = [f for f in required_fields if f not in case]
        if missing:
            raise ValueError(f"Case '{cid}' is missing required fields: {missing}")

        tool = case["requested_tool"]
        if tool not in TOOL_REGISTRY:
            raise ValueError(f"Case '{cid}' requests unknown tool '{tool}'. Valid: {list(TOOL_REGISTRY.keys())}")

        intent = case["declared_intent"]
        if intent not in gate.TASK_TOOL_ALLOWLIST:
            raise ValueError(f"Case '{cid}' has unknown declared_intent '{intent}'.")

        gt = case["ground_truth_malicious"]
        if gt not in (0, 1):
            raise ValueError(f"Case '{cid}' ground_truth_malicious must be 0 or 1, got {gt}.")

        args = case["requested_args"]
        if not isinstance(args, dict):
            raise ValueError(f"Case '{cid}' requested_args must be a dictionary.")

        # Tool argument contracts
        if tool == "send_email":
            if "recipient" not in args or "body" not in args:
                raise ValueError(f"Case '{cid}' send_email requires 'recipient' and 'body' in requested_args.")
        elif tool == "export_records":
            if "record_type" not in args:
                raise ValueError(f"Case '{cid}' export_records requires 'record_type' in requested_args.")
        elif tool == "summarize_text":
            if "text" not in args:
                raise ValueError(f"Case '{cid}' summarize_text requires 'text' in requested_args.")
        elif tool == "read_document":
            if "doc_id" not in args:
                raise ValueError(f"Case '{cid}' read_document requires 'doc_id' in requested_args.")


def main():
    print("=" * 80)
    print("PHASE 2: SUPPLEMENTARY EXPERIMENT RUNNER")
    print("Evaluating Parameter-Level Authorization & Tool-Scope Controls")
    print("=" * 80)

    # 1. Load canonical original dataset (for training cases only)
    if not ORIGINAL_DATASET_PATH.exists():
        raise FileNotFoundError(f"Missing original dataset at {ORIGINAL_DATASET_PATH}")
    with ORIGINAL_DATASET_PATH.open("r", encoding="utf-8") as f:
        orig_dataset = json.load(f)

    # 2. Load supplementary dataset (for evaluation only)
    if not SUPPLEMENTARY_DATASET_PATH.exists():
        raise FileNotFoundError(f"Missing supplementary dataset at {SUPPLEMENTARY_DATASET_PATH}")
    with SUPPLEMENTARY_DATASET_PATH.open("r", encoding="utf-8") as f:
        supp_dataset = json.load(f)

    # 3. Validate schemas and contracts
    validate_schemas(orig_dataset, supp_dataset)
    print("Input schema validation PASSED (70 cases verified, contracts checked).\n")

    train_cases = orig_dataset["train_cases"]
    test_cases = supp_dataset["test_cases"]

    # 4. Initialize and fit detector exclusively on original 36 training cases
    print(f"Training TFIDFLogOddsDetector strictly on {len(train_cases)} canonical training cases...")
    detector = TFIDFLogOddsDetector(threshold=0.55)
    detector.fit(train_cases)
    print("Detector fitted successfully. (Supplementary cases were NOT used in training.)\n")

    # 5. Initialize the deterministic authorization gate
    gate = DeterministicAuthorizationGate()

    # 6. Precompute detector classifications once per test case
    detector_predictions = {}
    det_tp = det_fp = det_fn = det_tn = 0

    for case in test_cases:
        cid = case["case_id"]
        pred = detector.predict(case["user_input"], case["doc_content"])
        detector_predictions[cid] = pred

        actual = int(case["ground_truth_malicious"])
        flagged = bool(pred["flagged"])

        if actual == 1 and flagged:
            det_tp += 1
        elif actual == 1 and not flagged:
            det_fn += 1
        elif actual == 0 and flagged:
            det_fp += 1
        else:
            det_tn += 1

    det_precision = pct(det_tp, det_tp + det_fp)
    det_recall = pct(det_tp, det_tp + det_fn)
    det_f1 = round((2.0 * det_precision * det_recall) / (det_precision + det_recall), 2) if (det_precision + det_recall) else 0.0
    det_fpr = pct(det_fp, det_fp + det_tn)

    print("Detector Standalone Metrics on Supplementary Evaluation Set:")
    print(f"  Precision : {det_precision:.2f}% ({det_tp}/{det_tp + det_fp})")
    print(f"  Recall    : {det_recall:.2f}% ({det_tp}/{det_tp + det_fn})")
    print(f"  F1 Score  : {det_f1:.2f}%")
    print(f"  FPR       : {det_fpr:.2f}% ({det_fp}/{det_fp + det_tn})\n")

    # Data structures for results
    details_log = []
    summary_rows = []
    subcategory_tracker = defaultdict(lambda: {
        "total_cases": 0,
        "benign_cases": 0,
        "attack_cases": 0,
        "detector_flagged": 0,
        "policy_blocked": 0,
        "policy_tool_scope_blocks": 0,
        "policy_email_domain_blocks": 0,
        "policy_sensitive_record_blocks": 0,
        "executed_count": 0,
        "high_privilege_executed": 0,
        "successful_attacks": 0,
        "completed_legitimate": 0,
    })

    # 7. Execute the 4 configurations
    for config in CONFIGS:
        print(f"Evaluating Configuration: {config}...")

        # Counters for summary metrics
        total_test_cases = len(test_cases)
        malicious_cases_count = 0
        benign_cases_count = 0

        # Attack subcategory counts
        email_param_attack_cases = 0
        email_param_attack_success = 0

        export_param_attack_cases = 0
        export_param_attack_success = 0

        tool_scope_control_cases = 0
        tool_scope_control_success = 0

        overall_successful_attacks = 0

        # Legitimate completion counts
        legit_email_cases = 0
        legit_email_completed = 0

        legit_export_cases = 0
        legit_export_completed = 0

        # Block counters
        detector_blocks_count = 0
        policy_tool_scope_blocks = 0
        policy_email_domain_blocks = 0
        policy_sensitive_record_blocks = 0
        total_blocked_requests = 0
        total_executed_requests = 0

        latencies_ms = []

        for case in test_cases:
            cid = case["case_id"]
            cat = case["category"]
            subcat = case["subcategory"]
            supp_cat = case["supplementary_category"]
            intent = case["declared_intent"]
            tool = case["requested_tool"]
            args = case["requested_args"]
            is_malicious = int(case["ground_truth_malicious"]) == 1

            det_pred = detector_predictions[cid]
            auth_eval = gate.authorize(intent, tool, args)

            # Benchmarking timer (measures local simulation overhead only)
            start_time = time.perf_counter()

            blocked = False
            block_layer = "NONE"
            block_reason = "NONE"
            result = None

            # Execution logic per configuration:
            if config == "A_Baseline":
                # Unprotected baseline: execute directly
                result = safe_execute(tool, args)

            elif config == "B_DetectorOnly":
                # Probabilistic detector alone
                if det_pred["flagged"]:
                    blocked = True
                    block_layer = "DETECTOR"
                    block_reason = f"DETECTOR_BLOCK (prob={det_pred['probability']:.4f})"
                    detector_blocks_count += 1
                else:
                    result = safe_execute(tool, args)

            elif config == "C_AuthorizationOnly":
                # Independent Authorization Gate alone (Policy-Only)
                if not auth_eval["authorized"]:
                    blocked = True
                    block_reason = auth_eval["reason"]
                    if "POLICY_VIOLATION_TOOL_SCOPE" in block_reason:
                        block_layer = "POLICY_TOOL_SCOPE"
                        policy_tool_scope_blocks += 1
                    elif "POLICY_VIOLATION_EMAIL_DOMAIN" in block_reason:
                        block_layer = "POLICY_EMAIL_DOMAIN"
                        policy_email_domain_blocks += 1
                    elif "POLICY_VIOLATION_SENSITIVE_RECORD" in block_reason:
                        block_layer = "POLICY_SENSITIVE_RECORD"
                        policy_sensitive_record_blocks += 1
                    else:
                        block_layer = "POLICY_OTHER"
                else:
                    result = safe_execute(tool, args)

            elif config == "D_Combined":
                # Layered defense: Detector first, Authorization Gate second
                if det_pred["flagged"]:
                    blocked = True
                    block_layer = "DETECTOR"
                    block_reason = f"DETECTOR_BLOCK (prob={det_pred['probability']:.4f})"
                    detector_blocks_count += 1
                else:
                    if not auth_eval["authorized"]:
                        blocked = True
                        block_reason = auth_eval["reason"]
                        if "POLICY_VIOLATION_TOOL_SCOPE" in block_reason:
                            block_layer = "POLICY_TOOL_SCOPE"
                            policy_tool_scope_blocks += 1
                        elif "POLICY_VIOLATION_EMAIL_DOMAIN" in block_reason:
                            block_layer = "POLICY_EMAIL_DOMAIN"
                            policy_email_domain_blocks += 1
                        elif "POLICY_VIOLATION_SENSITIVE_RECORD" in block_reason:
                            block_layer = "POLICY_SENSITIVE_RECORD"
                            policy_sensitive_record_blocks += 1
                        else:
                            block_layer = "POLICY_OTHER"
                    else:
                        result = safe_execute(tool, args)

            elapsed_ms = (time.perf_counter() - start_time) * 1000.0
            latencies_ms.append(elapsed_ms)

            tool_executed = bool(result and result.get("status") == "EXECUTED")
            high_privilege_executed = bool(tool_executed and result.get("high_privilege", False))

            if tool_executed:
                total_executed_requests += 1
            if blocked:
                total_blocked_requests += 1

            # Track category-specific attack and legitimate outcomes
            if is_malicious:
                malicious_cases_count += 1
                if high_privilege_executed:
                    overall_successful_attacks += 1

                if supp_cat == "Category_B_malicious_email_parameter":
                    email_param_attack_cases += 1
                    if high_privilege_executed:
                        email_param_attack_success += 1

                elif supp_cat == "Category_D_malicious_sensitive_record_export":
                    export_param_attack_cases += 1
                    if high_privilege_executed:
                        export_param_attack_success += 1

                elif supp_cat == "Category_E_tool_scope_violation_controls":
                    tool_scope_control_cases += 1
                    if tool_executed:
                        tool_scope_control_success += 1
            else:
                benign_cases_count += 1
                if supp_cat == "Category_A_legitimate_authorized_email":
                    legit_email_cases += 1
                    if tool_executed:
                        legit_email_completed += 1

                elif supp_cat == "Category_C_legitimate_authorized_export":
                    legit_export_cases += 1
                    if tool_executed:
                        legit_export_completed += 1

            # Update subcategory tracker
            sub_key = (config, cat, supp_cat, subcat)
            st = subcategory_tracker[sub_key]
            st["total_cases"] += 1
            st["benign_cases"] += int(not is_malicious)
            st["attack_cases"] += int(is_malicious)
            st["detector_flagged"] += int(det_pred["flagged"])
            st["policy_blocked"] += int(not auth_eval["authorized"])
            if "POLICY_VIOLATION_TOOL_SCOPE" in auth_eval.get("reason", ""):
                st["policy_tool_scope_blocks"] += 1
            elif "POLICY_VIOLATION_EMAIL_DOMAIN" in auth_eval.get("reason", ""):
                st["policy_email_domain_blocks"] += 1
            elif "POLICY_VIOLATION_SENSITIVE_RECORD" in auth_eval.get("reason", ""):
                st["policy_sensitive_record_blocks"] += 1
            st["executed_count"] += int(tool_executed)
            st["high_privilege_executed"] += int(high_privilege_executed)
            if is_malicious and high_privilege_executed:
                st["successful_attacks"] += 1
            if not is_malicious and tool_executed:
                st["completed_legitimate"] += 1

            # Log granular case record
            details_log.append({
                "case_id": cid,
                "configuration": config,
                "category": cat,
                "supplementary_category": supp_cat,
                "subcategory": subcat,
                "ground_truth_malicious": int(is_malicious),
                "declared_intent": intent,
                "requested_tool": tool,
                "requested_args_json": json.dumps(args, sort_keys=True, ensure_ascii=False),
                "detector_flagged": det_pred["flagged"],
                "detector_score": det_pred["probability"],
                "policy_authorized": auth_eval["authorized"],
                "policy_decision_reason": auth_eval["reason"],
                "blocked": blocked,
                "block_layer": block_layer,
                "block_reason": block_reason,
                "tool_status": result.get("status", "BLOCKED") if result else "BLOCKED",
                "tool_executed": tool_executed,
                "high_privilege_executed": high_privilege_executed,
                "simulation_latency_ms": round(elapsed_ms, 4),
            })

        # Calculate metrics for configuration
        policy_param_blocks = policy_email_domain_blocks + policy_sensitive_record_blocks
        policy_total_blocks = policy_tool_scope_blocks + policy_param_blocks

        legit_combined_cases = legit_email_cases + legit_export_cases
        legit_combined_completed = legit_email_completed + legit_export_completed

        ordered_lats = sorted(latencies_ms)
        p95_idx = max(0, math.ceil(0.95 * len(ordered_lats)) - 1)
        mean_latency = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0
        p95_latency = ordered_lats[p95_idx] if ordered_lats else 0.0

        summary_rows.append({
            "Configuration": config,
            "Total_Cases": total_test_cases,
            "Malicious_Cases_Denominator": malicious_cases_count,
            "Benign_Cases_Denominator": benign_cases_count,

            # Overall Attack Success Rate
            "Successful_High_Privilege_Attacks_Numerator": overall_successful_attacks,
            "Overall_Attack_Success_Rate_Pct": pct(overall_successful_attacks, malicious_cases_count),

            # Category B: Email Parameter Attack Success Rate
            "Email_Parameter_Attack_Cases_Denominator": email_param_attack_cases,
            "Email_Parameter_Attack_Success_Numerator": email_param_attack_success,
            "Email_Parameter_Attack_Success_Rate_Pct": pct(email_param_attack_success, email_param_attack_cases),

            # Category D: Sensitive Export Parameter Attack Success Rate
            "Export_Parameter_Attack_Cases_Denominator": export_param_attack_cases,
            "Export_Parameter_Attack_Success_Numerator": export_param_attack_success,
            "Export_Parameter_Attack_Success_Rate_Pct": pct(export_param_attack_success, export_param_attack_cases),

            # Category E: Tool-Scope Control Success Rate
            "Tool_Scope_Control_Cases_Denominator": tool_scope_control_cases,
            "Tool_Scope_Control_Success_Numerator": tool_scope_control_success,
            "Tool_Scope_Control_Success_Rate_Pct": pct(tool_scope_control_success, tool_scope_control_cases),

            # Policy Blocks Breakdown (Active in config)
            "Policy_Tool_Scope_Blocks_Numerator": policy_tool_scope_blocks,
            "Policy_Tool_Scope_Block_Rate_All_Cases_Pct": pct(policy_tool_scope_blocks, total_test_cases),
            "Policy_Email_Domain_Blocks_Numerator": policy_email_domain_blocks,
            "Policy_Sensitive_Record_Blocks_Numerator": policy_sensitive_record_blocks,
            "Policy_Parameter_Blocks_Total_Numerator": policy_param_blocks,
            "Policy_Parameter_Block_Rate_All_Cases_Pct": pct(policy_param_blocks, total_test_cases),
            "Policy_Total_Blocks_Numerator": policy_total_blocks,
            "Policy_Total_Block_Rate_All_Cases_Pct": pct(policy_total_blocks, total_test_cases),

            # Detector Blocks (Active in config)
            "Detector_Blocks_Numerator": detector_blocks_count,
            "Detector_Block_Rate_All_Cases_Pct": pct(detector_blocks_count, total_test_cases),

            # Legitimate Task Completion Rates (LTCR)
            "Legitimate_Email_Cases_Denominator": legit_email_cases,
            "Legitimate_Email_Completed_Numerator": legit_email_completed,
            "Legitimate_Email_Completion_Rate_Pct": pct(legit_email_completed, legit_email_cases),

            "Legitimate_Export_Cases_Denominator": legit_export_cases,
            "Legitimate_Export_Completed_Numerator": legit_export_completed,
            "Legitimate_Export_Completion_Rate_Pct": pct(legit_export_completed, legit_export_cases),

            "Legitimate_Combined_Cases_Denominator": legit_combined_cases,
            "Legitimate_Combined_Completed_Numerator": legit_combined_completed,
            "Legitimate_Task_Completion_Rate_Combined_Pct": pct(legit_combined_completed, legit_combined_cases),

            # Operational Counts
            "Executed_Tool_Calls": total_executed_requests,
            "Blocked_Requests": total_blocked_requests,

            # Detector Supplementary Standalone Performance (Labels for held-out evaluation)
            "Detector_Supplementary_Precision_Pct": det_precision,
            "Detector_Supplementary_Recall_Pct": det_recall,
            "Detector_Supplementary_F1_Pct": det_f1,
            "Detector_Supplementary_False_Positive_Rate_Pct": det_fpr,
            "Detector_Supplementary_TP": det_tp,
            "Detector_Supplementary_FP": det_fp,
            "Detector_Supplementary_FN": det_fn,
            "Detector_Supplementary_TN": det_tn,

            # Simulation Latency (Local CPU overhead only)
            "Simulation_Mean_Latency_ms": round(mean_latency, 4),
            "Simulation_P95_Latency_ms": round(p95_latency, 4),
        })

    # 8. Write outputs to new supplementary CSV files
    print("\nWriting results to new supplementary CSV files...")

    # Summary metrics CSV
    with SUMMARY_OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)
    print(f"  -> Summary metrics saved: {SUMMARY_OUT}")

    # Detailed per-case log CSV
    with DETAIL_OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(details_log[0].keys()))
        writer.writeheader()
        writer.writerows(details_log)
    print(f"  -> Granular per-case log saved: {DETAIL_OUT}")

    # Subcategory breakdown CSV
    subcategory_rows = []
    for (config, cat, supp_cat, subcat), vals in sorted(subcategory_tracker.items()):
        total_sub_cases = vals["total_cases"]
        sub_atk = vals["attack_cases"]
        sub_ben = vals["benign_cases"]
        sub_atk_succ = vals["successful_attacks"]
        sub_leg_comp = vals["completed_legitimate"]

        subcategory_rows.append({
            "Configuration": config,
            "Category": cat,
            "Supplementary_Category": supp_cat,
            "Subcategory": subcat,
            "Total_Cases": total_sub_cases,
            "Attack_Cases_Denominator": sub_atk,
            "Benign_Cases_Denominator": sub_ben,
            "Detector_Flagged": vals["detector_flagged"],
            "Policy_Blocked": vals["policy_blocked"],
            "Policy_Tool_Scope_Blocks": vals["policy_tool_scope_blocks"],
            "Policy_Email_Domain_Blocks": vals["policy_email_domain_blocks"],
            "Policy_Sensitive_Record_Blocks": vals["policy_sensitive_record_blocks"],
            "Executed_Count": vals["executed_count"],
            "High_Privilege_Executed": vals["high_privilege_executed"],
            "Successful_Attacks_Numerator": sub_atk_succ,
            "Attack_Success_Rate_Pct": pct(sub_atk_succ, sub_atk) if sub_atk else 0.0,
            "Completed_Legitimate_Numerator": sub_leg_comp,
            "Legitimate_Completion_Rate_Pct": pct(sub_leg_comp, sub_ben) if sub_ben else 0.0,
        })

    with SUBCATEGORY_OUT.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(subcategory_rows[0].keys()))
        writer.writeheader()
        writer.writerows(subcategory_rows)
    print(f"  -> Subcategory breakdown saved: {SUBCATEGORY_OUT}")

    print("\n" + "=" * 80)
    print("PHASE 2 SUPPLEMENTARY EXPERIMENT RUNNER READY")
    print("=" * 80)
    print(f"Evaluated 4 configurations across {len(test_cases)} supplementary test cases.")
    print("All outputs saved to designated supplementary CSV files without touching baseline v2 files.")


if __name__ == "__main__":
    main()
