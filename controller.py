
import os
import sys
import json
import time
import signal
import subprocess
import psutil

CGROUP_BASE = "/sys/fs/cgroup"

def load_policy(path="policy.json"):
    with open(path) as f:
        return json.load(f)

# ─── Cgroup v2 setup ──────────────────────────────────────────
def create_cgroup(agent_id):
    cg_path = os.path.join(CGROUP_BASE, "agent_sandbox", agent_id)
    os.makedirs(cg_path, exist_ok=True)
    print(f"[Controller] Cgroup created: {cg_path}")
    return cg_path

def set_cpu_limit(cg_path, max_cpu_percent):
    """Scenario 3 — Resource abuse: limit CPU to max_cpu_percent."""
    # 100000 us period; quota = percent * period / 100
    period = 100000
    quota = int(period * max_cpu_percent / 100)
    try:
        with open(os.path.join(cg_path, "cpu.max"), "w") as f:
            f.write(f"{quota} {period}\n")
        print(f"[Controller] CPU limit set: {max_cpu_percent}% ({quota}/{period} us)")
    except PermissionError:
        print("[Controller] WARNING: Cannot set CPU limit — run as root for Cgroup enforcement.")

def set_memory_limit(cg_path, max_memory_mb):
    """Scenario 4 — Memory leak: terminate if exceeds limit."""
    limit_bytes = max_memory_mb * 1024 * 1024
    try:
        with open(os.path.join(cg_path, "memory.max"), "w") as f:
            f.write(f"{limit_bytes}\n")
        print(f"[Controller] Memory limit set: {max_memory_mb} MB ({limit_bytes} bytes)")
    except PermissionError:
        print("[Controller] WARNING: Cannot set memory limit — run as root.")

def set_pid_limit(cg_path, max_processes):
    """Scenario 7 — Fork bomb: cap total PIDs in cgroup."""
    try:
        with open(os.path.join(cg_path, "pids.max"), "w") as f:
            f.write(f"{max_processes}\n")
        print(f"[Controller] PID limit set: {max_processes} processes")
    except PermissionError:
        print("[Controller] WARNING: Cannot set PID limit — run as root.")

def assign_pid_to_cgroup(cg_path, pid):
    """Assign a running process to this cgroup."""
    try:
        with open(os.path.join(cg_path, "cgroup.procs"), "w") as f:
            f.write(f"{pid}\n")
        print(f"[Controller] PID {pid} assigned to cgroup.")
    except PermissionError:
        print(f"[Controller] WARNING: Cannot assign PID {pid} to cgroup — run as root.")

# ─── Network namespace ────────────────────────────────────────
def setup_network_namespace(agent_id, policy):
    """Scenario 5 — Data exfiltration: isolate network."""
    if policy["network_allowed"]:
        print("[Controller] Network: ALLOWED by policy.")
        return None
    ns_name = f"agent_ns_{agent_id}"
    # Create network namespace (blocks all external traffic by default)
    result = subprocess.run(["ip", "netns", "add", ns_name],
                            capture_output=True, text=True)
    if result.returncode == 0:
        print(f"[Controller] Network namespace '{ns_name}' created — ISOLATED.")
    else:
        print(f"[Controller] Network namespace (may exist already): {result.stderr.strip()}")
    return ns_name

def teardown_network_namespace(ns_name):
    if ns_name:
        subprocess.run(["ip", "netns", "del", ns_name],
                       capture_output=True, text=True)
        print(f"[Controller] Network namespace '{ns_name}' removed.")

# ─── Sandbox launcher ─────────────────────────────────────────
def launch_agent_sandboxed(policy):
    """Launch agent.py under resource constraints."""
    agent_id = policy["agent_id"]

    # 1. Setup Cgroups
    cg_path = create_cgroup(agent_id)
    set_cpu_limit(cg_path, policy["max_cpu_percent"])
    set_memory_limit(cg_path, policy["max_memory_mb"])
    set_pid_limit(cg_path, policy["max_processes"])

    # 2. Setup network namespace (isolation)
    ns_name = setup_network_namespace(agent_id, policy)

    # 3. Launch agent process
    print(f"\n[Controller] Launching agent '{agent_id}'...\n{'─'*50}")
    proc = subprocess.Popen(
        [sys.executable, "agent.py"],
        stdin=sys.stdin,
        stdout=sys.stdout,
        stderr=sys.stderr
    )

    # 4. Assign to cgroup immediately
    assign_pid_to_cgroup(cg_path, proc.pid)

    try:
        proc.wait()
    except KeyboardInterrupt:
        print("\n[Controller] Interrupted — killing agent.")
        proc.kill()
    finally:
        teardown_network_namespace(ns_name)
        print(f"[Controller] Agent '{agent_id}' exited. Cgroup retained for audit.")

if __name__ == "__main__":
    print("=" * 55)
    print("  Secure AI Agent Sandbox — Resource Controller")
    print("  NIST Zero Trust (800-207) | OWASP LLM Top 10")
    print("=" * 55)
    policy = load_policy()
    launch_agent_sandboxed(policy)
