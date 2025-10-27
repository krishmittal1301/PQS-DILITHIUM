import socket
import pickle  
from main import KeyGen, sign

HOST = '127.0.0.1'  
PORT = 65432

public_key, private_key = KeyGen()

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.bind((HOST, PORT))
    s.listen(1)
    print("Server listening on port", PORT)
    
    conn, addr = s.accept()
    with conn:
        print(f"Connected by {addr}")
        data = conn.recv(4096)
        if not data:
            print("No data received")
            exit(0)
        
        message = data.decode()
        print(f"Received message: {message}")
        
        signature = sign(private_key, message)
        
        payload = {'public_key': public_key, 'signature': signature}
        conn.sendall(pickle.dumps(payload))
        print("Signature sent successfully!")
