
import os
import sys
import time
import json
import psutil
import signal
import datetime

LOG_PATH = "/tmp/sandbox/monitor_log.txt"

def load_policy(path="policy.json"):
    with open(path) as f:
        return json.load(f)

def get_proc_stats(pid):
    """Read directly from /proc/<pid>/stat — raw OS data."""
    try:
        proc = psutil.Process(pid)
        cpu = proc.cpu_percent(interval=0.5)
        mem_mb = proc.memory_info().rss / (1024 * 1024)
        n_threads = proc.num_threads()
        status = proc.status()
        return cpu, mem_mb, n_threads, status
    except psutil.NoSuchProcess:
        return None, None, None, "dead"

def check_violations(cpu, mem_mb, policy):
    """Compare metrics against policy thresholds — return list of violations."""
    violations = []
    if cpu is not None and cpu > policy["max_cpu_percent"]:
        violations.append(f"CPU EXCEEDED: {cpu:.1f}% > {policy['max_cpu_percent']}%")
    if mem_mb is not None and mem_mb > policy["max_memory_mb"]:
        violations.append(f"MEMORY EXCEEDED: {mem_mb:.1f} MB > {policy['max_memory_mb']} MB")
    return violations

def kill_agent(pid, reason):
    """OOM / violation kill — Scenarios 3 & 4."""
    print(f"\n[Monitor] ⚠ KILLING agent PID {pid} — {reason}")
    try:
        os.kill(pid, signal.SIGKILL)
    except ProcessLookupError:
        pass

def monitor(pid, policy, interval=1.0):
    os.makedirs("/tmp/sandbox", exist_ok=True)
    print(f"[Monitor] Watching PID {pid} | Interval: {interval}s")
    print(f"[Monitor] Thresholds — CPU: {policy['max_cpu_percent']}% | RAM: {policy['max_memory_mb']} MB")
    print(f"{'─'*60}")
    print(f"{'Time':20} {'CPU%':8} {'RAM(MB)':10} {'Threads':8} {'Status':10}")
    print(f"{'─'*60}")

    with open(LOG_PATH, "w") as log:
        log.write("time,cpu_percent,ram_mb,threads,status,violations\n")

        while True:
            cpu, mem_mb, threads, status = get_proc_stats(pid)
            now = datetime.datetime.now().strftime("%H:%M:%S")

            if status == "dead":
                print(f"[Monitor] PID {pid} no longer exists. Monitoring stopped.")
                break

            violations = check_violations(cpu, mem_mb, policy)
            violation_str = "; ".join(violations) if violations else "OK"

            # Console output
            flag = "⚠" if violations else " "
            print(f"{flag} {now:18} {cpu:7.1f}% {mem_mb:9.1f}  {threads:7}  {status:10}  {violation_str}")

            # Log to file
            log.write(f"{now},{cpu:.2f},{mem_mb:.2f},{threads},{status},{violation_str}\n")
            log.flush()

            # Enforce kill on severe violations
            for v in violations:
                if "MEMORY" in v:
                    kill_agent(pid, v)
                    return

            time.sleep(interval)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python monitor.py <PID>")
        print("  Get PID by running controller.py first, then check ps aux | grep agent.py")
        sys.exit(1)
    pid = int(sys.argv[1])
    policy = load_policy()
    try:
        monitor(pid, policy)
    except KeyboardInterrupt:
        print("\n[Monitor] Stopped.")
