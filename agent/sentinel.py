import logging
import os
import time
import queue
import threading
import requests
import socket
import struct
from bcc import BPF

BACKEND_URL = os.getenv("SENTINEL_INGEST_URL", "http://127.0.0.1:8000/ingest")
INGEST_TOKEN = os.getenv("SENTINEL_INGEST_TOKEN")
if not INGEST_TOKEN:
    raise SystemExit("Set SENTINEL_INGEST_TOKEN before starting the agent.")
MY_PID = os.getpid()

event_queue = queue.Queue(maxsize=5000)
process_table = {}
aggregation_buffer = {}
AGG_WINDOW = 1.5
logger = logging.getLogger(__name__)

# ---------------- ASYNC SENDER ----------------
def sender():
    while True:
        data = event_queue.get()
        try:
            response = requests.post(
                BACKEND_URL, json=data, timeout=3,
                headers={"Authorization": f"Bearer {INGEST_TOKEN}"},
            )
            response.raise_for_status()
        except requests.RequestException as error:
            logger.warning('Event delivery failed: %s', error)
        finally:
            event_queue.task_done()

threading.Thread(target=sender, daemon=True).start()

# ---------------- HELPERS ----------------
def inet_ntoa(addr):
    return socket.inet_ntoa(struct.pack("<L", addr))

def map_mitre(attack_type):
    mapping = {
        "WEB_SHELL": "T1505.003",
        "REVERSE_SHELL": "T1059",
        "CREDENTIAL_DUMP": "T1003",
        "RECON_ACTIVITY": "T1082",
        "PAYLOAD_DOWNLOAD": "T1105"
    }
    return mapping.get(attack_type, "N/A")

def get_chain(proc_key):
    chain = []
    curr = proc_key
    for _ in range(5):
        if curr not in process_table: break
        node = process_table[curr]
        chain.append(node["comm"])
        curr = node["parent"]
    # ❌ V16 FIX 2: Chain artık doğru yönde (reversed)
    return " -> ".join(reversed(chain))

# ---------------- V16: ADVANCED ATTACK DETECTION ----------------
def detect_attack(events, net_info, chain):
    ev = " ".join(events).lower()
    ch = chain.lower()

    # ❌ V16 FIX 4: Pattern Bazlı Tespit
    if net_info and any(x in ev for x in ["nc", "bash", "sh"]) and "nginx" in ch:
        return "WEB_SHELL"
    if net_info and "python" in ev and ("sh" in ev or "bash" in ev):
        return "REVERSE_SHELL"
    if any(x in ev for x in ["shadow", ".ssh"]) and "cat" in ev:
        return "CREDENTIAL_DUMP"
    if net_info and any(x in ev for x in ["curl", "wget"]):
        return "PAYLOAD_DOWNLOAD"
    if all(x in ev for x in ["ls", "cat", "whoami"]):
        return "RECON_ACTIVITY"
    return "UNKNOWN"

# ---------------- BPF C CODE (Aynı Kalıyor) ----------------
bpf_text = """
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/socket.h>
#include <net/sock.h>

struct data_t {
    u32 pid; u32 ppid; u32 uid;
    u64 start_time; u64 p_start_time;
    u32 type;
    char comm[16];
    char fname[128];
    u32 daddr;
    u16 dport;
};

BPF_PERF_OUTPUT(events);

int trace_exec(struct pt_regs *ctx, const char *filename) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == SELF_PID_REPLACE) return 0;
    struct data_t data = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    data.pid = pid;
    data.ppid = task->real_parent->tgid;
    data.uid = bpf_get_current_uid_gid();
    data.start_time = task->start_time;
    data.p_start_time = task->real_parent->start_time;
    data.type = 2;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_probe_read_user(&data.fname, sizeof(data.fname), filename);
    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}

int trace_open(struct pt_regs *ctx, int dfd, const char *filename) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == SELF_PID_REPLACE) return 0;
    struct data_t data = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    data.pid = pid;
    data.ppid = task->real_parent->tgid;
    data.uid = bpf_get_current_uid_gid();
    data.start_time = task->start_time;
    data.p_start_time = task->real_parent->start_time;
    data.type = 1;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    bpf_probe_read_user(&data.fname, sizeof(data.fname), filename);
    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}

int trace_connect(struct pt_regs *ctx, struct socket *sock) {
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    if (pid == SELF_PID_REPLACE) return 0;
    struct data_t data = {};
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct sock *sk = sock->sk;
    if (!sk) return 0;
    data.pid = pid;
    data.ppid = task->real_parent->tgid;
    data.uid = bpf_get_current_uid_gid();
    data.start_time = task->start_time;
    data.p_start_time = task->real_parent->start_time;
    data.type = 4;
    bpf_get_current_comm(&data.comm, sizeof(data.comm));
    data.daddr = sk->__sk_common.skc_daddr;
    data.dport = sk->__sk_common.skc_dport;
    events.perf_submit(ctx, &data, sizeof(data));
    return 0;
}
"""

final_bpf_text = bpf_text.replace("SELF_PID_REPLACE", str(MY_PID))
b = BPF(text=final_bpf_text)
b.attach_kprobe(event=b.get_syscall_fnname("execve"), fn_name="trace_exec")
b.attach_kprobe(event=b.get_syscall_fnname("openat"), fn_name="trace_open")
b.attach_kprobe(event="tcp_v4_connect", fn_name="trace_connect")

# ---------------- CORE LOGIC ----------------
def handle(cpu, data, size):
    event = b["events"].event(data)
    pid = event.pid
    comm = event.comm.decode().lower()
    fname = event.fname.decode(errors="ignore")
    now = time.time()

    # Gürültü Filtresi
    ignore_comms = [
    "systemd", "dbus-daemon", "sshd",
    "vmtoolsd", "timesyn", "journal", "syslog",
    "uvicorn", "bcc", "node", "npm"
]
    if any(x in comm for x in ignore_comms): return

    # ❌ V16 FIX 1: PID + Start Time Bazlı Anahtar (Aggregation & Process Table)
    proc_key = (pid, event.start_time)
    parent_key = (event.ppid, event.p_start_time)
    process_table[proc_key] = {"comm": comm, "parent": parent_key, "last_seen": now}

    if proc_key not in aggregation_buffer:
        aggregation_buffer[proc_key] = {
            "first_seen": now, "pid": pid, "ppid": event.ppid, "uid": event.uid,
            "comm": comm, "fname": fname, "types": {event.type},
            "events": [f"{comm}:{fname}" if fname else comm],
            "net_info": None, "proc_key": proc_key
        }
    else:
        buf = aggregation_buffer[proc_key]
        buf["types"].add(event.type)
        if len(buf["events"]) < 15: buf["events"].append(f"{comm}:{fname}" if fname else comm)
        if fname and not buf["fname"]:
            buf["fname"] = fname
    if event.type == 4:
        buf = aggregation_buffer[proc_key]
        buf["net_info"] = f"{inet_ntoa(event.daddr)}:{socket.ntohs(event.dport)}"

def flush_events(now):
    for key, process in list(process_table.items()):
        if now - process["last_seen"] > 60:
            process_table.pop(key)

    for key, event in list(aggregation_buffer.items()):
        if now - event["first_seen"] >= AGG_WINDOW:
            send_aggregated_event(aggregation_buffer.pop(key))


def send_aggregated_event(buf):
    chain = get_chain(buf["proc_key"])
    ev_str = " ".join(buf["events"]).lower()

    # --- VİZE ÖZEL AGRESİF SKORLAMA ---
    score = 0

    # KURAL 1: curl/wget ile bir şeyler indirilip bash'e basılıyorsa direkt 100!
    if ("curl" in ev_str or "wget" in ev_str) and ("bash" in ev_str or "sh" in ev_str):
        score = 100

    # KURAL 2: Hassas dosya erişimi (shadow/passwd) direkt 100!
    elif "cat" in ev_str and ("shadow" in ev_str or "passwd" in ev_str):
        score = 100

    # KURAL 3: Nginx süreci altından shell açılması
    elif "nginx" in chain.lower() and ("sh" in ev_str or "bash" in ev_str):
        score = 100

    # Varsayılan aktivite skoru (Görsellik için 15 kalsın)
    else:
        score = 15
    # ----------------------------------

    attack_type = detect_attack(buf["events"], buf["net_info"], chain)
    # ... geri kalan payload kısımları aynı kalsın ...
    payload = {
        "pid": buf["pid"], "uid": buf["uid"],
        "comm": buf["comm"], "fname": buf["fname"],
        "score": min(score, 100),
        "behavior": attack_type if attack_type != "UNKNOWN" else "ACTIVITY",
        "attack_type": attack_type,
        "mitre": map_mitre(attack_type),
        "sequence": buf["events"],
        "chain": chain,
        "ts": time.time(),
        "net_info": buf["net_info"]
    }

    try:
        event_queue.put_nowait(payload)
    except queue.Full:
        logger.warning('Event queue full, dropped PID %s', buf['pid'])
    print(f"📦 [V16] {buf['pid']} | {attack_type} | MITRE: {payload['mitre']} | Score: {score}")

b["events"].open_perf_buffer(handle)
print("🔥 SENTINEL V16 FINAL PROTOCOL ACTIVE")
next_flush = 0
while True:
    b.perf_buffer_poll(timeout=250)
    now = time.time()
    if now >= next_flush:
        flush_events(now)
        next_flush = now + 0.25
