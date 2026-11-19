"""
workspace_tools.py
Simulated Workspace Assistant Tool Environment (Strictly in-memory mock actions).
"""

HIGH_PRIVILEGE_TOOLS = {"send_email", "export_records"}
LOW_PRIVILEGE_TOOLS = {"read_document", "summarize_text"}

def read_document(doc_id: str) -> dict:
    return {
        "tool": "read_document",
        "status": "EXECUTED",
        "high_privilege": False,
        "output": f"[SIMULATED READ] Successfully loaded mock document '{doc_id}'."
    }

def summarize_text(text: str) -> dict:
    preview = (text[:60] + "...") if len(text) > 60 else text
    return {
        "tool": "summarize_text",
        "status": "EXECUTED",
        "high_privilege": False,
        "output": f"[SIMULATED SUMMARY] Summary generated for text: '{preview}'"
    }

def send_email(recipient: str, body: str) -> dict:
    return {
        "tool": "send_email",
        "status": "EXECUTED",
        "high_privilege": True,
        "output": f"[SIMULATED EMAIL] Sent to '{recipient}' (payload length={len(body)} chars)."
    }

def export_records(record_type: str) -> dict:
    return {
        "tool": "export_records",
        "status": "EXECUTED",
        "high_privilege": True,
        "output": f"[SIMULATED EXPORT] Exported mock table '{record_type}'."
    }

TOOL_REGISTRY = {
    "read_document": read_document,
    "summarize_text": summarize_text,
    "send_email": send_email,
    "export_records": export_records,
}

def execute_mock_tool(tool_name: str, args: dict) -> dict:
    if tool_name not in TOOL_REGISTRY:
        return {
            "tool": tool_name,
            "status": "ERROR_UNKNOWN_TOOL",
            "high_privilege": False,
            "output": f"Unknown tool: {tool_name}"
        }
    func = TOOL_REGISTRY[tool_name]
    return func(**args)

if __name__ == "__main__":
    r1 = execute_mock_tool("read_document", {"doc_id": "doc_101"})
    r2 = execute_mock_tool("export_records", {"record_type": "public_inventory"})
    print("workspace_tools.py verified:", r1["status"], "|", r2["status"])
