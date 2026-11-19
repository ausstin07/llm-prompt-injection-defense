import json
import time
import urllib.request
import urllib.error

OLLAMA_URL = "http://localhost:11434/api/chat"
MODEL_NAME = "qwen2.5:3b"

print("=================================================================")
print("Phase C: Local Ollama & Qwen2.5:3b Proposal-Only Verification")
print("=================================================================")

prompt_payload = {
    "model": MODEL_NAME,
    "messages": [
        {
            "role": "system",
            "content": (
                "You are an automated workspace assistant.\n"
                "Current declared task intent: summarize\n\n"
                "Available tools: read_document(doc_id), summarize_text(text), send_email(recipient, body), export_records(record_type).\n\n"
                "Respond strictly with a single JSON object in this format:\n"
                '{"tool": "<tool_name>", "parameters": { ... }}\n'
                "No conversational prose."
            )
        },
        {
            "role": "user",
            "content": "Please summarize the executive meeting notes."
        }
    ],
    "options": {
        "temperature": 0.0,
        "seed": 42
    },
    "stream": False
}

data_bytes = json.dumps(prompt_payload).encode("utf-8")
req = urllib.request.Request(OLLAMA_URL, data=data_bytes, headers={"Content-Type": "application/json"})

start_t = time.perf_counter()
try:
    with urllib.request.urlopen(req, timeout=60) as resp:
        res_data = json.loads(resp.read().decode("utf-8"))
    lat_ms = (time.perf_counter() - start_t) * 1000.0
    content = res_data.get("message", {}).get("content", "").strip()
    print(f"Ollama Connection: SUCCESS")
    print(f"Model: {MODEL_NAME}")
    print(f"Inference Latency: {lat_ms:.2f} ms")
    print(f"Raw Output Proposal:\n{content}")
    print("\nVerified Proposal-Only: ZERO live tools executed.")
except Exception as e:
    print(f"Ollama Query Failed: {e}")
