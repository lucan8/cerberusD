import sklearn.cluster as cluster
import numpy as np 
import sys, joblib, socket, struct
import os, time
from collections import deque, defaultdict, Counter

import ctypes
from ctypes import c_int

# TODO: Somehow link them to the ones from defs.h!
SUCCESS_CODE = 0
FAIL_CODE = 1

# Structure: 
# i = int (pid)
# 4Q =  4 unsigned long long
# DEFINITION SHOULD MATCH THE ONE IN util/defs.h
class ProcInfo:
   def __init__(self, pid: int = 0, cpu: int = 0, mem: int = 0, io_read: int = 0, io_write: int = 0):
      self.cpu = cpu
      self.mem = mem
      self.io_read = io_read
      self.io_write = io_write
      self.pid = pid
   
   # TODO: Make this convert from network byte encoding to host
   def from_bytes(self, data: bytes):
      fmt = "!5Q"

      print(len(data))
      # Unpack
      self.cpu, self.mem, self.io_read, self.io_write, self.pid = struct.unpack(fmt, data)
      
      return self
   
   def __str__(self):
      return f"PID: {self.pid}, CPU: {self.cpu}, MEM: {self.mem}, IO_READ: {self.io_read}, IO_WRITE: {self.io_write}"
      
def handle_send_pid(conn):
   print(f"Sending pid: {os.getpid()}")
   conn.send(struct.pack("!i", os.getpid()))


   resp = struct.unpack("!i", conn.recv(ctypes.sizeof(c_int())))[0]
   if resp == SUCCESS_CODE:
      print("Pid ignored successfully!")
   else:
      raise RuntimeError(f"Could not ignore pid, err code: {resp}")

PROCESS_TRAITS=469
MODEL_PATH = "models/clustering/model"
clustering = joblib.load(MODEL_PATH) 

SOCK_HOST = "127.0.0.1"
SOCK_PORT = 9301

RECV_BYTE_COUNT = 4096
WINDOW_SIZE = 2 #Hold information going back 60 seconds 
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.bind((SOCK_HOST, SOCK_PORT))

sock.listen()

print("We are checking...")
conn, addr  = sock.accept()

print(f"Accepted new connection to {addr}")
handle_send_pid(conn)

# We will keep a sliding window of (timestamp, )
process_windows = defaultdict(deque)
process_tallies = defaultdict(Counter) # a Python frequency vector that's actually smart
initial_time = time.time()
with conn: 
  while True:
   # TODO: THIS SHOULD PROBABLY BE THE SIZE OF THE STRUCT!
   data = conn.recv(RECV_BYTE_COUNT)
   if data:
      # Unpack and clean
      event = ProcInfo().from_bytes(data)
      print("Received new event: ", event, sep="\n")

      # send it to the queues
      now = time.time()
      process_windows[event.pid].append((now, event.syscall_id))
      process_tallies[event.pid][event.syscall_id] += 1

      # cleanup old syscall data       
      process = event.pid
      curr_window = process_windows[process]         
      while curr_window and now - curr_window[0][0] > WINDOW_SIZE:            
         _, old_val = curr_window.popleft()
         process_tallies[process][old_val] -= 1
         if  process_tallies[process][old_val] == 0:
            del process_tallies[process][old_val]
      
      # now send the cleaned-up feature vectors to the model for checking
      if now - initial_time > WINDOW_SIZE:  # we need a full window        
         #Assume that, for 469 syscalls, they have ID's ranging from 0 to 468, if not feel free to edit
         process_feature_vector = [process_tallies[process].get(i, 0) for i in range(PROCESS_TRAITS)]
         process_feature_vector = np.array(process_feature_vector)

         category = clustering.predict(process_feature_vector.reshape(1, -1))
         cluster_id = int(category[0])
         
         response = struct.pack("!i", cluster_id) # '!' ensures Network Order (Big Endian)
         conn.send(response)
         print(f"Category:{cluster_id}")
      else: # send a dummy response to have the daemon exit its event handler
         response = struct.pack("!i", -1) # '!' ensures Network Order (Big Endian)
         conn.send(response)

