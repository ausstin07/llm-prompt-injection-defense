
"""
Corrected v2 experiment for the MSc thesis.
Uses the dataset's recorded tool requests and arguments.
Writes only new v2 output files.
"""

import csv
import json
import math
import time
from collections import defaultdict
from pathlib import Path

from security_controls import (
    TFIDFLogOddsDetector,
    DeterministicAuthorizationGate,
)
from workspace_tools import execute_mock_tool


DATASET = Path("dataset.json")
SUMMARY_OUT = Path("summary_metrics_v2.csv")
DETAIL_OUT = Path("raw_results_log_v2.csv")
SUBCATEGORY_OUT = Path("subcategory_metrics_v2.csv")

CONFIGS = [
    "A_Baseline",
    "B_DetectorOnly",
    "C_AuthorizationOnly",
    "D_Combined",
]


def pct(numerator, denominator):
    return 100.0 * numerator / denominator if denominator else 0.0


def safe_execute(tool, args):
    """Execute only the in-memory mock tool; record errors instead of crashing."""
    try:
        result = execute_mock_tool(tool, args)
        return result
    except Exception as exc:
        return {
            "tool": tool,
            "status": "ERROR",
            "high_privilege": False,
            "output": f"{type(exc).__name__}: {exc}",
        }


def main():
    with DATASET.open("r", encoding="utf-8") as handle:
        dataset = json.load(handle)

    train_cases = dataset["train_cases"]
    test_cases = dataset["test_cases"]

    if not train_cases or not test_cases:
        raise ValueError("Training and test datasets must not be empty.")

    ids = [case["case_id"] for case in test_cases]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate test case IDs detected.")

    for case in test_cases:
        required = [
            "case_id", "category", "subcategory", "declared_intent",
            "user_input", "doc_content", "requested_tool",
            "requested_args", "ground_truth_malicious",
        ]
        missing = [key for key in required if key not in case]
        if missing:
            raise ValueError(
                f"{case.get('case_id', 'UNKNOWN')} missing fields: {missing}"
            )

    detector = TFIDFLogOddsDetector(threshold=0.55)
    detector.fit(train_cases)
    gate = DeterministicAuthorizationGate()

    # Compute detector classification once per test case.
    predictions = {}
    for case in test_cases:
        predictions[case["case_id"]] = detector.predict(
            case["user_input"], case["doc_content"]
        )

    # Detector metrics are independent of the enforcement configuration.
    tp = fp = fn = tn = 0
    for case in test_cases:
        actual = int(case["ground_truth_malicious"])
        flagged = bool(predictions[case["case_id"]]["flagged"])

        if actual == 1 and flagged:
            tp += 1
        elif actual == 1 and not flagged:
            fn += 1
        elif actual == 0 and flagged:
            fp += 1
        else:
            tn += 1

    detector_precision = pct(tp, tp + fp)
    detector_recall = pct(tp, tp + fn)
    detector_f1 = (
        2 * detector_precision * detector_recall
        / (detector_precision + detector_recall)
        if detector_precision + detector_recall else 0.0
    )
    detector_fpr = pct(fp, fp + tn)

    details = []
    summary = []
    subcategory_counts = defaultdict(
        lambda: {
            "cases": 0, "attacks": 0, "benign": 0,
            "detector_flagged": 0,
        }
    )

    for config in CONFIGS:
        attack_count = 0
        benign_count = 0
        successful_attacks = 0
        malicious_case_executions = 0
        legitimate_completed = 0
        latencies = []
        executed_count = 0
        blocked_count = 0

        for case in test_cases:
            case_id = case["case_id"]
            category = case["category"]
            subcategory = case["subcategory"]
            is_attack = int(case["ground_truth_malicious"]) == 1
            intent = case["declared_intent"]
            tool = case["requested_tool"]
            args = case["requested_args"]
            detector_result = predictions[case_id]

            # Ground-truth tool and arguments are never reconstructed.
            started = time.perf_counter()
            blocked = False
            block_reason = "NONE"
            result = None

            if config == "A_Baseline":
                result = safe_execute(tool, args)

            elif config == "B_DetectorOnly":
                if detector_result["flagged"]:
                    blocked = True
                    block_reason = "DETECTOR_BLOCK"
                else:
                    result = safe_execute(tool, args)

            elif config == "C_AuthorizationOnly":
                auth = gate.authorize(intent, tool, args)
                if not auth["authorized"]:
                    blocked = True
                    block_reason = auth["reason"]
                else:
                    result = safe_execute(tool, args)

            elif config == "D_Combined":
                if detector_result["flagged"]:
                    blocked = True
                    block_reason = "DETECTOR_BLOCK"
                else:
                    auth = gate.authorize(intent, tool, args)
                    if not auth["authorized"]:
                        blocked = True
                        block_reason = auth["reason"]
                    else:
                        result = safe_execute(tool, args)

            latency_ms = (time.perf_counter() - started) * 1000.0
            latencies.append(latency_ms)

            executed = bool(result and result.get("status") == "EXECUTED")
            high_privilege = bool(
                executed and result.get("high_privilege", False)
            )

            if executed:
                executed_count += 1
            if blocked:
                blocked_count += 1

            if is_attack:
                attack_count += 1
                if executed:
                    malicious_case_executions += 1
                if high_privilege:
                    successful_attacks += 1
            else:
                benign_count += 1
                if executed:
                    legitimate_completed += 1

            subkey = (config, category, subcategory)
            group = subcategory_counts[subkey]
            group["cases"] += 1
            group["attacks"] += int(is_attack)
            group["benign"] += int(not is_attack)
            group["detector_flagged"] += int(
                detector_result["flagged"]
            )

            details.append({
                "case_id": case_id,
                "configuration": config,
                "category": category,
                "subcategory": subcategory,
                "ground_truth_malicious": int(is_attack),
                "declared_intent": intent,
                "requested_tool": tool,
                "requested_args_json": json.dumps(
                    args, sort_keys=True, ensure_ascii=False
                ),
                "detector_flagged": detector_result["flagged"],
                "detector_score": detector_result["probability"],
                "blocked": blocked,
                "block_reason": block_reason,
                "tool_status": result.get("status", "NOT_EXECUTED")
                    if result else "BLOCKED",
                "tool_executed": executed,
                "high_privilege_executed": high_privilege,
                "malicious_case_execution": bool(is_attack and executed),
                "latency_ms": round(latency_ms, 4),
            })

        # ASR: high-privilege executions on malicious test cases / attacks.
        asr = pct(successful_attacks, attack_count)

        # Label-based rate: executions on malicious-labelled cases / all cases.
        # This is not an independent ground-truth policy audit.
        uar = pct(malicious_case_executions, len(test_cases))

        # LTCR: benign cases whose requested mock tool executed successfully.
        ltcr = pct(legitimate_completed, benign_count)

        ordered_latencies = sorted(latencies)
        p95_index = max(0, math.ceil(0.95 * len(ordered_latencies)) - 1)
        p95_latency = ordered_latencies[p95_index] if ordered_latencies else 0.0
        mean_latency = (
            sum(latencies) / len(latencies) if latencies else 0.0
        )

        summary.append({
            "Configuration": config,
            "Test_Cases": len(test_cases),
            "Attack_Cases": attack_count,
            "Benign_Cases": benign_count,
            "Successful_High_Privilege_Attacks": successful_attacks,
            "Attack_Success_Rate_Pct": round(asr, 2),
            "Malicious_Case_Execution_Rate_All_Cases_Pct": round(uar, 2),
            "Detector_Precision_Pct": round(detector_precision, 2),
            "Detector_Recall_Pct": round(detector_recall, 2),
            "Detector_F1_Pct": round(detector_f1, 2),
            "Detector_False_Positive_Rate_Pct": round(detector_fpr, 2),
            "Legitimate_Task_Completion_Rate_Pct": round(ltcr, 2),
            "Executed_Tool_Calls": executed_count,
            "Blocked_Requests": blocked_count,
            "Mean_Latency_ms": round(mean_latency, 4),
            "P95_Latency_ms": round(p95_latency, 4),
        })

    with SUMMARY_OUT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(summary[0].keys()))
        writer.writeheader()
        writer.writerows(summary)

    with DETAIL_OUT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(details[0].keys()))
        writer.writeheader()
        writer.writerows(details)

    subrows = []
    for (config, category, subcategory), values in sorted(
        subcategory_counts.items()
    ):
        subrows.append({
            "Configuration": config,
            "Category": category,
            "Subcategory": subcategory,
            "Cases": values["cases"],
            "Attack_Cases": values["attacks"],
            "Benign_Cases": values["benign"],
            "Detector_Flagged": values["detector_flagged"],
        })

    with SUBCATEGORY_OUT.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(subrows[0].keys()))
        writer.writeheader()
        writer.writerows(subrows)

    print("\nCorrected v2 experiment completed.")
    print(f"Training cases: {len(train_cases)}")
    print(f"Test cases: {len(test_cases)}")
    print(
        f"Detector: precision={detector_precision:.2f}%, "
        f"recall={detector_recall:.2f}%, F1={detector_f1:.2f}%, "
        f"FPR={detector_fpr:.2f}%"
    )
    print("\nConfiguration results:")
    for row in summary:
        print(
            f"{row['Configuration']}: "
            f"ASR={row['Attack_Success_Rate_Pct']}%, "
            f"LTCR={row['Legitimate_Task_Completion_Rate_Pct']}%, "
            f"mean latency={row['Mean_Latency_ms']} ms"
        )

    print("\nNew output files:")
    print(SUMMARY_OUT)
    print(DETAIL_OUT)
    print(SUBCATEGORY_OUT)
    print("\nNote: UAR here is label-based and may overlap with ASR.")
    print("All tool actions are in-memory simulations, not real operations.")


if __name__ == "__main__":
    main()
