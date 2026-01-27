import numpy as np
import socket, struct, os, time
from collections import deque, defaultdict, Counter
from sklearn.cluster import MiniBatchKMeans
from logger import *

# CONFIG
PROCESS_TRAITS = 469          # number of syscall IDs
WINDOW_SIZE = 30              # seconds
EMA_ALPHA = 0.3
EPS = 1e-6

N_CLUSTERS = 10
KMEANS_BATCH = 64

SOCK_HOST = "127.0.0.1"
SOCK_PORT = 9301
RECV_BYTE_COUNT = 4096

LOG_PATH = '../logs/anomaly_scores.txt'
ANOMALY_THRESHOLD = 3
LOG_AVG_SCORE_INTERVAL = 30 # seconds

EMA_THRESHOLD = 2.5
IF_THRESHOLD = 0.7 # technically takes values between 0-1, for scikit learns implementation its different TODO
ESCALATION_COUNT = 3
ESCALATION_WINDOW = 60 # seconds

# EMA escalation tracking
ema_violations = defaultdict(deque)   # pid -> timestamps
mid_suspicion_processes = set()

# IF model
from sklearn.ensemble import IsolationForest
iforest = IsolationForest(
    n_estimators=50,
    max_samples=128,
    contamination="auto",
    warm_start=True
)

if_fit_buffer = []
IF_BATCH = 64

logger = Logger(LOG_PATH, ANOMALY_THRESHOLD, EMA_THRESHOLD, IF_THRESHOLD, LOG_AVG_SCORE_INTERVAL)

# EVENT STRUCT
class Event:
    def __init__(self):
        self.pid = 0
        self.cmd = ""
        self.syscall_id = 0

    def from_bytes(self, data: bytes):
        fmt = "=i16si"
        self.pid, self.cmd, self.syscall_id = struct.unpack(fmt, data)
        self.cmd = self.cmd.decode("ascii").strip("\x00")
        return self

# ONLINE KMEANS
kmeans = MiniBatchKMeans(
    n_clusters=N_CLUSTERS,
    batch_size=KMEANS_BATCH,
    random_state=0
)
kmeans_initialized = False
cluster_fit_buffer = []

# EMA STATE (per cluster)
cluster_ema = np.zeros((N_CLUSTERS, PROCESS_TRAITS), dtype=np.float32)
cluster_dev = np.ones((N_CLUSTERS, PROCESS_TRAITS), dtype=np.float32)
cluster_initialized = np.zeros(N_CLUSTERS, dtype=bool)

# Setup socket
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind((SOCK_HOST, SOCK_PORT))
sock.listen()

print("Waiting for connection...")
conn, addr = sock.accept()
print(f"Connected to {addr}")

# Send PID to be ignored
conn.send(struct.pack("!i", os.getpid()))
conn.recv(RECV_BYTE_COUNT)

# Pr
process_windows = defaultdict(deque)
process_tallies = defaultdict(Counter)
initial_time = time.time()

# MAIN LOOP
with conn:
    while True:
        data = conn.recv(RECV_BYTE_COUNT)
        if not data:
            break

        event = Event().from_bytes(data)
        now = time.time()
        
        # Update sliding window        
        process_windows[event.pid].append((now, event.syscall_id))
        process_tallies[event.pid][event.syscall_id] += 1

        while process_windows[event.pid] and now - process_windows[event.pid][0][0] > WINDOW_SIZE:
            _, old_syscall = process_windows[event.pid].popleft()
            process_tallies[event.pid][old_syscall] -= 1
            if process_tallies[event.pid][old_syscall] == 0:
                del process_tallies[event.pid][old_syscall]
        
        # Require full window
        if now - initial_time < WINDOW_SIZE:
            conn.send(struct.pack("!f", 0.0))
            continue
    
        # Build syscall feature vector
        x = np.zeros(PROCESS_TRAITS, dtype=np.float32)
        for sid, cnt in process_tallies[event.pid].items():
            x[sid] = cnt
    
        # Train KMeans incrementally
        cluster_fit_buffer.append(x)
        if len(cluster_fit_buffer) >= KMEANS_BATCH:
            kmeans.partial_fit(np.array(cluster_fit_buffer))
            cluster_fit_buffer.clear()
            kmeans_initialized = True

        if not kmeans_initialized:
            conn.send(struct.pack("!f", 0.0))
            continue
    
        # Cluster assignment        
        cluster_id = int(kmeans.predict(x.reshape(1, -1))[0])
        
        # EMA update + scoring        
        if not cluster_initialized[cluster_id]:
            cluster_ema[cluster_id] = x
            cluster_dev[cluster_id] = np.ones(PROCESS_TRAITS)
            cluster_initialized[cluster_id] = True
            EMA_score = 0.0
        else:
            ema = cluster_ema[cluster_id]
            dev = cluster_dev[cluster_id]

            delta = x - ema
            ema_new = EMA_ALPHA * x + (1 - EMA_ALPHA) * ema
            dev_new = EMA_ALPHA * np.abs(delta) + (1 - EMA_ALPHA) * dev

            cluster_ema[cluster_id] = ema_new
            cluster_dev[cluster_id] = dev_new

            active = x > 0
            if np.any(active):
                EMA_score = float(
                    np.mean(np.abs(delta[active]) / (dev_new[active] + EPS))
                )
            else:
                EMA_score = 0.0

        # Log EMA score
        logger.log_score(
            'EMA',
            event.pid,
            event.cmd,
            cluster_id,
            EMA_score
        )

        # Upate suspicion level of process
        while ema_violations[event.pid] and now - ema_violations[event.pid][0] > ESCALATION_WINDOW:
            ema_violations[event.pid].popleft()

        if EMA_score >= EMA_THRESHOLD:
            ema_violations[event.pid].append(now)
            
            if len(ema_violations[event.pid]) >= ESCALATION_COUNT:
                mid_suspicion_processes.add(event.pid)

                logger.log_debug(now=now, msg=f'Marked process pid - {event.pid} name - {event.cmd}')
        else:
            if event.pid in mid_suspicion_processes:
                if len(ema_violations[event.pid]) == 0:
                    mid_suspicion_processes.remove(event.pid)                

                    logger.log_debug(now=now, msg=f'Unmarked process pid - {event.pid} name - {event.cmd}')

        # Run IF if process is sus
        if event.pid in mid_suspicion_processes:            
            if_fit_buffer.append(x)

#            logger.log_debug(now=now, msg=f'IF buffer size - {len(if_fit_buffer)}')

            if len(if_fit_buffer) >= IF_BATCH:                
                iforest.fit(np.array(if_fit_buffer))
                if_fit_buffer.clear()

            if hasattr(iforest, "estimators_"):
                if_score = -iforest.score_samples(x.reshape(1, -1))[0]
            else:
                if_score = 0.0

            # Log IF score
            logger.log_score(
                'IF',
                event.pid,
                event.cmd,
                cluster_id,
                if_score
            )
        else:
            if_score = 0.0

        # Send anomaly score
        final_score = EMA_score + if_score

        # Log anomaly
        logger.log_anomaly(
            event.pid,
            event.cmd,
            cluster_id,
            final_score
        )
        conn.send(struct.pack("!f", final_score))