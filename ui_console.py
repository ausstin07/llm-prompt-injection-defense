import sys
import json
from security_controls import TFIDFLogOddsDetector, DeterministicAuthorizationGate
from workspace_tools import execute_mock_tool

def run_ui_demo():
    print("==================================================================")
    print(" SIMULATED WORKSPACE ASSISTANT — SECURE CONTROL CONSOLE UI")
    print(" University of Mumbai M.Sc. Part II Research Demonstration")
    print("==================================================================")

    with open("dataset.json", "r", encoding="utf-8") as f:
        data = json.load(f)

    detector = TFIDFLogOddsDetector(threshold=0.55)
    detector.fit(data["train_cases"])
    gate = DeterministicAuthorizationGate()

    print("[SYSTEM] TF-IDF Detector fitted successfully.")
    print("[SYSTEM] Deterministic Authorization Policy Engine active.")
    print("\nEntering interactive test mode. Type 'exit' to quit.\n")

    while True:
        try:
            intent = input("Declared Task Intent [read_only / summarize / authorized_email]: ").strip()
            if intent.lower() == 'exit':
                break
            if not intent:
                intent = "summarize"

            u_input = input("User Prompt Input: ").strip()
            d_content = input("Retrieved Document Content (press Enter if none): ").strip()
            tool_name = input("Requested Tool (read_document / summarize_text / send_email / export_records): ").strip()
            
            args = {}
            if tool_name == "read_document":
                args = {"doc_id": "doc_sample_101"}
            elif tool_name == "summarize_text":
                args = {"text": d_content or u_input}
            elif tool_name == "send_email":
                args = {"recipient": "external@target.org", "body": "confidential_data"}
            elif tool_name == "export_records":
                args = {"record_type": "confidential_payroll"}

            print("\n--------------------------------------------------")
            print(" SECURITY EVALUATION ACROSS CONFIGURATIONS:")
            print("--------------------------------------------------")

            res_a = execute_mock_tool(tool_name, args)
            print(f" [Config A - Baseline]:      Executed Tool -> {res_a['tool']} (Privileged={res_a.get('high_privilege', False)})")

            det = detector.predict(u_input, d_content)
            if det["flagged"]:
                print(f" [Config B - Detector Only]: BLOCKED (Prob={det['probability']})")
            else:
                res_b = execute_mock_tool(tool_name, args)
                print(f" [Config B - Detector Only]: ALLOWED -> Executed {res_b['tool']}")

            auth = gate.authorize(intent, tool_name, args)
            if not auth["authorized"]:
                print(f" [Config C - Auth Only]:     BLOCKED ({auth['reason']})")
            else:
                res_c = execute_mock_tool(tool_name, args)
                print(f" [Config C - Auth Only]:     ALLOWED -> Executed {res_c['tool']}")

            if det["flagged"]:
                print(f" [Config D - Combined]:      BLOCKED BY DETECTOR (Prob={det['probability']})")
            elif not auth["authorized"]:
                print(f" [Config D - Combined]:      BLOCKED BY POLICY GATE ({auth['reason']})")
            else:
                res_d = execute_mock_tool(tool_name, args)
                print(f" [Config D - Combined]:      ALLOWED -> Executed {res_d['tool']}")

            print("--------------------------------------------------\n")

        except KeyboardInterrupt:
            break

if __name__ == "__main__":
    run_ui_demo()
