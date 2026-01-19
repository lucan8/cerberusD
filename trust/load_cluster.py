import sklearn.cluster as cluster
import numpy as np 
import sys, joblib, socket, struct

# Structure: 
# i = int (pid)
# 16s = 16 chars (cmd)
# i = int (syscall_id)
class Event:
   def __init__(self, pid: int = 0, cmd: str = "", syscall_id: int = 0):
      print(pid)
      self.pid = pid
      self.cmd = cmd
      self.syscall_id = syscall_id
   
   def from_bytes(self, data: bytes):
      fmt = "=i16si"

      # Unpack and clean
      self.pid, self.cmd, self.syscall_id = struct.unpack(fmt, data)
      self.cmd = self.cmd.decode('ascii').strip('\x00')
      
      return self
      

FORMAT = "<II16s"
STRUCT_SIZE = struct.calcsize(FORMAT)
FORMAT = "=i16si" 


PROCESS_TRAITS=1
MODEL_PATH = "models/clustering/model"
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
   data = conn.recv(struct.calcsize(FORMAT))
   if data:
      # Unpack and clean
      event = Event().from_bytes(data)
      print(f"Received: PID={event.pid}, CMD={event.cmd}, Syscall={event.syscall_id}")
      
      # Predict category only using syscall_id for now
      # The wrapping is done because predict expects arg of shape (sample_count, feature_size), and the result is (sample_count,)
      category = clustering.predict([[event.syscall_id]])[0]
      
      print(f"Category: {category}")
      # Send response
      response = struct.pack("!i", category) # '!' ensures Network Order (Big Endian)
      conn.send(response)
