import sklearn.cluster as cluster
import numpy as np 
import sys, joblib, socket, struct
import os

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
      
def handle_send_pid(conn):
   global RECV_BYTE_COUNT
   print(f"Sending pid: {os.getpid()}")
   conn.send(struct.pack("!i", os.getpid()))

   resp = conn.recv(RECV_BYTE_COUNT).decode("ascii")
   if resp == "GOT_PID":
      print("Pid ignored successfully!")
   else:
      raise RuntimeError(f"Could not ignore pid: {resp}")

PROCESS_TRAITS=1
MODEL_PATH = "models/clustering/model"
clustering = joblib.load(MODEL_PATH) 

SOCK_HOST = "127.0.0.1"
SOCK_PORT = 9301

RECV_BYTE_COUNT = 4096
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind((SOCK_HOST, SOCK_PORT))

sock.listen()

print("We are checking...")
conn, addr  = sock.accept()

print(f"Accepted new connection to {addr}")
handle_send_pid(conn)

with conn: 
  while True:
   data = conn.recv(RECV_BYTE_COUNT)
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
