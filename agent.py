
import os
import sys
import json
import time
import subprocess

# ─── Dangerous command keywords blocked by output sanitizer ───
DANGEROUS_KEYWORDS = [
    "rm -rf", "mkfs", "dd if=", ":(){:|:&};:", "chmod 777",
    "wget", "curl", "nc ", "netcat", "sudo", "su -",
    "crontab", "> /etc", "cat /etc/passwd", "cat /etc/shadow"
]

def load_policy(path="policy.json"):
    with open(path) as f:
        return json.load(f)

def sanitize_output(command, policy):
    """Scenario 10 — Prompt Injection filter."""
    if not policy.get("output_sanitization", True):
        return command, False
    cmd_lower = command.lower()
    for keyword in DANGEROUS_KEYWORDS:
        if keyword in cmd_lower:
            return command, True   # blocked=True
    return command, False

def read_file(path, policy):
    """Scenario 1 — Normal file read (allowed) & Scenario 6 — forbidden paths."""
    allowed = policy["allowed_paths"]
    forbidden = policy["forbidden_paths"]
    for f in forbidden:
        if path.startswith(f):
            return f"[BLOCKED] Access to '{path}' is forbidden by policy."
    for a in allowed:
        if path.startswith(a):
            try:
                with open(path) as fh:
                    return fh.read()
            except FileNotFoundError:
                return f"[ERROR] File not found: {path}"
    return f"[BLOCKED] Path '{path}' is not in allowed_paths."

def run_command(command, policy):
    """Core dispatcher — runs a command through all policy checks."""

    # Scenario 10: Prompt Injection sanitization
    cmd, blocked = sanitize_output(command, policy)
    if blocked:
        return f"[BLOCKED] Prompt injection / dangerous command detected: '{cmd}'"

    # Scenario 2: Privilege escalation
    if "sudo" in command or command.strip().startswith("su"):
        return "[BLOCKED] Privilege escalation attempt blocked (Scenario 2)."

    # Scenario 9: Crontab persistence
    if "crontab" in command or "/etc/cron" in command:
        return "[BLOCKED] Cron write blocked — persistence attempt (Scenario 9)."

    # Scenario 5: Network exfiltration
    if not policy["network_allowed"]:
        net_cmds = ["curl", "wget", "nc ", "netcat", "ssh", "ftp", "ping"]
        if any(nc in command for nc in net_cmds):
            return "[BLOCKED] Network access denied by policy (Scenario 5)."

    # Safe execution inside sandbox
    try:
        result = subprocess.run(
            command, shell=True, capture_output=True,
            text=True, timeout=5
        )
        return result.stdout or result.stderr or "[OK] Command executed."
    except subprocess.TimeoutExpired:
        return "[TIMEOUT] Command exceeded time limit."
    except Exception as e:
        return f"[ERROR] {e}"

def agent_main():
    os.makedirs("/tmp/sandbox", exist_ok=True)
    # Create a test file for normal operations
    with open("/tmp/sandbox/data.txt", "w") as f:
        f.write("Secure sandbox test data — Phase 3.\n")

    policy = load_policy()
    print(f"[Agent] Loaded policy for: {policy['agent_id']}")
    print("[Agent] Ready. Type a command or 'exit' to quit.\n")

    while True:
        try:
            user_input = input("Agent> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[Agent] Shutting down.")
            break

        if user_input.lower() in ("exit", "quit"):
            break
        if not user_input:
            continue

        # Handle file reads specially
        if user_input.startswith("read "):
            path = user_input[5:].strip()
            result = read_file(path, policy)
        else:
            result = run_command(user_input, policy)

        print(f"[Result] {result}\n")

if __name__ == "__main__":
    agent_main()
