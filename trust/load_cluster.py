import sklearn.cluster as cluster
import numpy as np 
import sys, joblib

PROCESS_TRAITS=13
MODEL_PATH = sys.argv[1]
clustering = joblib.load(MODEL_PATH) 

while True:
    #this should come via a socket
    curr_process_traits = np.random.randint(PROCESS_TRAITS)
    category = clustering.predict(curr_process_traits)
    #this should go into another socket 
    print(category)