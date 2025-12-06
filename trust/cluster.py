import sklearn.cluster as cluster
import numpy as np 

synth_data = np.random.randint(0, 19, (190, 13))

clustering = cluster.AffinityPropagation(random_state=29).fit(synth_data)

test = np.zeros(13)
print(clustering.predict([test]))