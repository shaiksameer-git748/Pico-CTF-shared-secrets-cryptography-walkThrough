# Pico-CTF-shared-secrets-cryptography-walkThrough
# 🔐 Shared Secrets – picoCTF Writeup

## Challenge Information

- **Challenge:** Shared Secrets
- **Category:** Cryptography
- **Difficulty:** Easy
- **Platform:** picoCTF

---

## Challenge Description

The challenge description states:

> *"A message was encrypted using a shared secret... but it looks like one side of the exchange leaked something. Can you piece together the secret and get the flag?"*

The title **Shared Secrets** immediately suggests the use of the **Diffie-Hellman Key Exchange** protocol, where two parties establish a common secret over an insecure channel.

---

# Reconnaissance

The first step was to inspect the provided source code rather than immediately writing a decryption script.

The source code revealed the use of the **Diffie-Hellman Key Exchange**.

```python
g = 2
p = getPrime(1048)

a = randint(2, p-2)
A = pow(g, a, p)

b = ???

shared = pow(A, b, p)
```

From the code:

- **g** → Generator
- **p** → Large prime modulus
- **a** → Server's private key
- **A** → Server's public key
- **b** → Client's private key
- **shared** → Shared secret

---

# Enumeration

The challenge provides the following values:

- Generator (`g`)
- Prime modulus (`p`)
- Server public key (`A`)
- Client private key (`b`)
- Encrypted flag (`enc`)

The most important observation was that the **client's private key (`b`) was leaked**.

Normally, Diffie-Hellman only exposes public values (`g`, `p`, `A`, `B`). Private values (`a`, `b`) must remain secret.

---

# Understanding the Vulnerability

Diffie-Hellman works as follows:

```
Alice

Private Key: a

Public Key:
A = g^a mod p
```

```
Bob

Private Key: b

Public Key:
B = g^b mod p
```

Both compute the same shared secret:

```
Alice:
Shared = B^a mod p

Bob:
Shared = A^b mod p
```

Since the challenge leaks **b**, anyone can compute the shared secret directly.

The source code itself tells us exactly how:

```python
shared = pow(A, b, p)
```

---

# Encryption Analysis

The flag is encrypted using XOR.

```python
enc = bytes([x ^ (shared % 256) for x in flag])
```

Instead of using the entire shared secret, only:

```python
shared % 256
```

is used as the XOR key.

---

# Exploitation

Following the source code, I substituted the provided challenge values into the existing logic.

First, I calculated the shared secret:

```python
shared = pow(A, b, p)
```

Then generated the XOR key:

```python
key = shared % 256
```

Since XOR is reversible:

```
Plaintext XOR Key = Ciphertext

Ciphertext XOR Key = Plaintext
```

I decrypted the ciphertext using the same XOR operation.

---

# Solver Script

```python
from Crypto.Util.number import *

g = 2

p = 2520609159009929347536387393563498975639833851464009529596306653948592129706406688397154482508143342649906304992943744287174782696018089880181218353683839481521675612601609781166049729597088517468177918998829464839334532869572792344076531667178728742790399860119736363722424122966218451041463273372651603890875287543

A = 791451817798551421425019537796986479783064478217819080700007654115657719883729010847026029739433119883200357511186360598648834336636215127080716489172129988570782291706578657989224420772835625044632447980711080027693574429736034184510115763702267066250562670847015949330608876832707054355872881534831092459752744534

b = 2214025115060717777202118390378463885971416817502000638417185263993584676072781441101216882399181123369745573814553627785271003376636927412998286834543669456582230812057167829290549630031027455783373831662247627668596197609798578004041770078906393675046891509334739674544185624487771672029509883254653684750655210027

enc = bytes.fromhex("7a636965495e4c716e625579396978397e553a6e3b3f3c386f6f77")

shared = pow(A, b, p)

key = shared % 256

flag = bytes([x ^ key for x in enc])

print(flag.decode())
```

---

# Output

```
picoCTF{dh_s3cr3t_0d1562ee}
```

---

# Why This Works

The challenge accidentally leaks one of the private Diffie-Hellman values (`b`).

Since the source code computes the shared secret using:

```python
shared = pow(A, b, p)
```

and all required values (`A`, `b`, and `p`) are provided, the shared secret can be recreated exactly.

The encryption key is derived using:

```python
shared % 256
```

Finally, because XOR is its own inverse, applying the same XOR operation with the recovered key reveals the original flag.

---

# Security Lessons Learned

- Diffie-Hellman is secure only if **private keys remain secret**.
- Leaking either private exponent (`a` or `b`) completely compromises the shared secret.
- Reading and understanding the source code is often enough to identify the intended vulnerability.
- XOR encryption is reversible when the key is known.
- Using only `shared % 256` as the encryption key significantly weakens the security because it reduces the key to a single byte.

---

# Key Takeaways

- Analyze the source code before writing an exploit.
- Identify the cryptographic algorithm.
- Look for leaked secrets or implementation mistakes.
- Follow the encryption process step by step and reverse each operation.
- Understanding the implementation is more valuable than memorizing scripts.

---

# Skills Practiced

- Source Code Analysis
- Diffie-Hellman Key Exchange
- Modular Exponentiation
- XOR Encryption
- Python Cryptography
- Cryptographic Vulnerability Analysis

---

# Methodology

```
Read Challenge
      ↓
Analyze Source Code
      ↓
Identify Diffie-Hellman
      ↓
Find Leaked Secret (b)
      ↓
Compute Shared Secret
      ↓
Generate XOR Key
      ↓
Reverse XOR
      ↓
Recover Flag
```

---

## Final Flag

```
picoCTF{dh_s3cr3t_0d1562ee}
```
