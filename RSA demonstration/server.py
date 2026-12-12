
import socket
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

# Generate RSA keys
private_key = rsa.generate_private_key(
    public_exponent=65537, key_size=2048
)
public_key = private_key.public_key()

# Convert public key into bytes
pub = public_key.public_bytes(
    serialization.Encoding.PEM,
    serialization.PublicFormat.SubjectPublicKeyInfo
)

def receive(sock):
    size = int.from_bytes(sock.recv(4), "big")
    data = b""
    while len(data) < size:
        data += sock.recv(size - len(data))
    return data

def send(sock, data):
    sock.sendall(len(data).to_bytes(4, "big") + data)

# Start server
with socket.socket() as server:
    server.bind(("127.0.0.1", 5000))
    server.listen()
    print("Waiting for client...")

    conn, addr = server.accept()
    with conn:
        send(conn, pub)  # Send public key to client
        encrypted = receive(conn)

        print("\nEncrypted message:", encrypted.hex())

        message = private_key.decrypt(
            encrypted,
            padding.OAEP(
                mgf=padding.MGF1(hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        print("Decrypted message:", message.decode())
