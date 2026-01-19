import sklearn.cluster as cluster
import numpy as np 
import joblib, sys
import os

PROCESS_TRAITS=1

MIN_SYSCALL_NR = 0
MAX_SYSCALL_NR = 469
SAMPLE_COUNT = 190
synth_data = np.random.randint(MIN_SYSCALL_NR, MAX_SYSCALL_NR, (SAMPLE_COUNT, PROCESS_TRAITS))
# synth_data = np.random.randint(MIN_SYSCALL_NR, MAX_SYSCALL_NR, SAMPLE_COUNT)
clustering = cluster.AffinityPropagation(random_state=29).fit(synth_data)

model_path = "models/clustering"
os.makedirs(model_path, exist_ok=True)
model_path = os.path.join(model_path, "model")

print(f"Saving model to {model_path}")
joblib.dump(clustering, model_path)