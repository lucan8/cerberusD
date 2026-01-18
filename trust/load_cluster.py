import sklearn.cluster as cluster
import numpy as np 
import sys, joblib, socket, struct

PROCESS_TRAITS=13
MODEL_PATH = sys.argv[1]
clustering = joblib.load(MODEL_PATH) 

SOCK_HOST = "127.0.0.1"
SOCK_PORT = 9301

sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind((SOCK_HOST, SOCK_PORT))

sock.listen()

print("We are checking...")
conn, addr  = sock.accept()
with conn: 
  while True:
     print("The eagle has landed")
     # this depends on what data we decide to send(time series and all)
     data = conn.recv(2048)
     # TODO: is this in the right format? 
     curr_process_traits = data[1:]
     curr_pid = data[0] 
     
     if len(curr_process_traits != PROCESS_TRAITS):
        raise ValueError("Lungime incorecta")
     category = clustering.predict(curr_process_traits)
     #this should go into another socket 
     reverse_payload = struct.pack("!.", category)
     conn.sendall(reverse_payload)

     print(category)