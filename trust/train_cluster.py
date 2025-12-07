import sklearn.cluster as cluster
import numpy as np 
import joblib, sys

PROCESS_TRAITS=13
synth_data = np.random.randint(0, 19, (190, PROCESS_TRAITS))
clustering = cluster.AffinityPropagation(random_state=29).fit(synth_data)

path = sys.argv[1] 
with open(path, 'wb') as file:
    joblib.dump(clustering, path)