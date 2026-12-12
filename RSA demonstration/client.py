
import socket
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

def receive(sock):
    size = int.from_bytes(sock.recv(4), "big")
    data = b""
    while len(data) < size:
        data += sock.recv(size - len(data))
    return data

def send(sock, data):
    sock.sendall(len(data).to_bytes(4, "big") + data)

with socket.socket() as client:
    client.connect(("127.0.0.1", 5000))

    # Receive server's public key
    pub_data = receive(client)
    public_key = serialization.load_pem_public_key(pub_data)

    message = input("Enter your message: ")

    # Encrypt message
    encrypted = public_key.encrypt(
        message.encode(),
        padding.OAEP(
            mgf=padding.MGF1(hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    print("\nEncrypted message:", encrypted.hex())

    # Send encrypted message
    send(client, encrypted)
