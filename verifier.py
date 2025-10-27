import socket
import pickle
from main import verify  

HOST = '127.0.0.1'
PORT = 65432

message = "Hello, this is a test message."

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.connect((HOST, PORT))
    
    s.sendall(message.encode())
    
    data = b""
    while True:
        packet = s.recv(4096)
        if not packet:
            break
        data += packet
    
    payload = pickle.loads(data)
    public_key = payload['public_key']
    signature = payload['signature']
    
    result = verify(public_key, signature, message)
    print("Verification result:", result)
