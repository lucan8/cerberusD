import numpy as np
import socket, struct, os, time
from collections import deque, defaultdict, Counter
from sklearn.cluster import MiniBatchKMeans
from sklearn.ensemble import IsolationForest
from logger import *

class FeatureNormalizer:

    def __init__(self, features_count, alpha=0.01):
        self.features_count = features_count
        self.mean = np.zeros(features_count, dtype=np.float32)
        self.var = np.ones(features_count, dtype=np.float32)
        self.alpha = alpha
        self.initialized = False

    def update(self, x):
        if not self.initialized:
            self.mean = x.copy()
            self.var = np.ones(self.features_count, dtype=np.float32)
            self.initialized = True
            return

        delta = x - self.mean
        self.mean += self.alpha * delta
        self.var = (1 - self.alpha) * self.var + self.alpha * (delta ** 2)

    def normalize(self, x):
        return (x - self.mean) / (np.sqrt(self.var) + EPS)
    

def preprocess_features(features):
    x = features.copy()

    # Log only the heavy-tailed fields
    LOG_INDICES = [
        2,  # mem
        3, 4,  # io_read, io_write
        14, 15, 16, 17  # tcp/udp byte counts
    ]

    for i in LOG_INDICES:
        x[i] = np.log1p(x[i])

    return x


# CONFIG
PROCESS_TRAITS = 18           # 5 (Daemon) + 13 (BPF) = 18 traits. PID is excluded from features.
EMA_ALPHA = 0.3
EPS = 1e-2

N_CLUSTERS = 10
KMEANS_BATCH = 64

SOCK_HOST = "127.0.0.1"
SOCK_PORT = 9302
RECV_BYTE_COUNT = 4096

LOG_PATH = '../logs/anomaly_scores.txt'
ANOMALY_THRESHOLD = 2
LOG_AVG_SCORE_INTERVAL = 30 # seconds

# EMA - 2.5, IF - 0.7, 0 for debug purposes
EMA_THRESHOLD = 0
IF_THRESHOLD = 0 # technically takes values between 0-1, for scikit learns implementation its different TODO
ESCALATION_COUNT = 3
ESCALATION_WINDOW = 30 # seconds

RETRAIN_WINDOW = 30 # seconds
retrain_samples = defaultdict(deque)
last_retrain_time = defaultdict(int)


# EVENT STRUCT
class Event:
    def __init__(self):
        self.pid = 0
        self.features = np.zeros(PROCESS_TRAITS, dtype=np.float32)
        self.cmd = 'sigma'

    def from_bytes(self, data: bytes):
        # 19 unsigned long longs (uint64_t)
        fmt = "=" + "Q" * 19
        unpacked = struct.unpack(fmt, data)

        # PID is last
        self.pid = unpacked[18]

        self.features = np.array(unpacked[:18], dtype=np.float32)
        return self
    
def setup_daemon_connection():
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

    return conn
    
if __name__ == '__main__':

    # EMA escalation tracking
    ema_violations = defaultdict(deque)   # pid -> timestamps
    mid_suspicion_processes = set()

    # IF model
    iforest = IsolationForest(
        n_estimators=50,
        max_samples=128,
        contamination="auto",
        warm_start=True
    )

    if_fit_buffer = []
    IF_BATCH = 64

    logger = Logger(LOG_PATH, ANOMALY_THRESHOLD, EMA_THRESHOLD, IF_THRESHOLD, LOG_AVG_SCORE_INTERVAL)
    normalizer = FeatureNormalizer(PROCESS_TRAITS)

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

    conn = setup_daemon_connection()

    # MAIN LOOP
    with conn:
        while True:
            data = conn.recv(RECV_BYTE_COUNT)
            if not data:
                break

            now = time.time()
            # Preprocess and normalize received features
            event = Event().from_bytes(data)        
            raw_x = preprocess_features(event.features)
            normalizer.update(raw_x)
            x = normalizer.normalize(raw_x)            
        
            # EMA-on-clusters scoring
            if kmeans_initialized:
                cluster_id = int(kmeans.predict(x.reshape(1, -1))[0])

                if not cluster_initialized[cluster_id]:
                    cluster_ema[cluster_id] = x
                    cluster_dev[cluster_id] = np.ones(PROCESS_TRAITS)
                    cluster_initialized[cluster_id] = True
                    EMA_score = 0.0
                else:
                    ema = cluster_ema[cluster_id]
                    dev = cluster_dev[cluster_id]

                    delta = x - ema
                    cluster_ema[cluster_id] = EMA_ALPHA * x + (1 - EMA_ALPHA) * ema
                    cluster_dev[cluster_id] = EMA_ALPHA * np.abs(delta) + (1 - EMA_ALPHA) * dev

                    EMA_score = float(np.mean(np.abs(delta) / (cluster_dev[cluster_id] + EPS)))
            else:
                EMA_score = 0.0
                cluster_id = -1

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

            # Update rolling windows
            retrain_samples[event.pid].append((now, x))            

            while retrain_samples[event.pid] and now - retrain_samples[event.pid][0][0] > RETRAIN_WINDOW:
                retrain_samples[event.pid].popleft()            

            # Aggregate retrain samples and retrain KMeans / IF
            if now - last_retrain_time[event.pid] >= RETRAIN_WINDOW:
                if len(retrain_samples[event.pid]) >= 5:  # safety: avoid tiny aggregates
                    agg = np.mean([v for _, v in retrain_samples[event.pid]], axis=0)

                    logger.log_debug(now, msg=f'Retraining using proc pid - {event.pid}')

                    # --- KMeans update ---
                    cluster_fit_buffer.append(agg)
                    if len(cluster_fit_buffer) >= KMEANS_BATCH:
                        kmeans.partial_fit(np.array(cluster_fit_buffer))
                        cluster_fit_buffer.clear()
                        kmeans_initialized = True

                    # --- IF update ---
                    if event.pid in mid_suspicion_processes:
                        if_fit_buffer.append(agg)
                        if len(if_fit_buffer) >= IF_BATCH:
                            iforest.fit(np.array(if_fit_buffer))
                            if_fit_buffer.clear()

                last_retrain_time[event.pid] = now

            # 6. IF scoring (only if suspicious)            
            if_score = 0.0
            if event.pid in mid_suspicion_processes and hasattr(iforest, "estimators_"):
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
            # The final score is cast to int as that is the expected type of the daemon
            conn.send(struct.pack("!i", int(final_score)))
