import qtala
public, secret = qtala.keypair()
ct = qtala.encrypt(public, b"hello qtala")
print(qtala.decrypt(secret, ct))
