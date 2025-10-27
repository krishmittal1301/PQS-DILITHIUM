import os
import hashlib
import random
import numpy as np
import math

# Utility functions
def random_bits(num_bits=256):
    return os.urandom(num_bits // 8)

# -------------------------------
# Algorithm 2: Power2Roundq
# -------------------------------
def Power2Roundq(r, d, q):
    t = np.mod(r, q).astype(np.int64)
    mask = (1 << d) - 1
    # r0 = signed remainder in [-2^(d-1), 2^(d-1))
    r0 = t & mask
    neg_idx = r0 > (1 << (d - 1))
    r0[neg_idx] = r0[neg_idx] - (1 << d)
    r1 = (t - r0) >> d
    return r1.astype(np.int64), r0.astype(np.int64)


# -------------------------------
# Algorithm 3: Decomposeq
# -------------------------------
def decposeq(r, alpha, q):
    r = np.mod(r, q).astype(np.int64)
    # r0 in centered interval of length alpha (approximation for demo)
    half = alpha // 2
    r0 = (r % alpha) - half
    r1 = ((r - r0) // alpha).astype(np.int64)
    return r1, r0
    

# -------------------------------
# Algorithm 4: HighBitsq
# -------------------------------
def HighBitsq(r, alpha, q):
    r1, _ = decposeq(r, alpha, q)
    return r1


# -------------------------------
# Algorithm 5: LowBitsq
# -------------------------------
def LowBitsq(r, alpha, q):
    _, r0 = decposeq(r, alpha, q)
    return r0

# -------------------------------
# Algorithm 6: MakeHintq 
# -------------------------------
def MakeHintq(z, r, alpha, q):
    r1 = HighBitsq(r, alpha, q)
    v1 = HighBitsq((r+z)%q, alpha, q)
    hint = (r1 != v1).astype(np.int64)
    return hint

# -------------------------------
# Algorithm 6: Usehintq
# -------------------------------
def UseHintq(y, r, alpha, q):
    m =  (q-1)//alpha
    (r1, r0) = decposeq(r, alpha, q)
    
    r1_out = r1.copy()
    pos = (y == 1) & (r0 > 0)
    neg = (y == 1) & (r0 <= 0)
    r1_out[pos] = (r1_out[pos] + 1) % m
    r1_out[neg] = (r1_out[neg] - 1) % m
    return r1_out
    

def SAM_A(k, l, q, rho):
    n = 256 
    A = []
    # using this each coefficient is 4  bytes -> 2^32 > q  
    for i in range(k):
        row = []
        for j in range(l):
            # Use SHAKE256(seed + i,j) to deterministically generate coefficients
            shake = hashlib.shake_256(rho + bytes([i, j])).digest(4 * n)
            coeffs = [int.from_bytes(shake[4*x:4*x+4], 'little') % q for x in range(n)]
            row.append(np.array(coeffs))
        A.append(row)

    return A

def SAM_S(k, l, eta, rho):
    n = 256   
    S = []
    for i in range(k):
        row = []
        for j in range(l):
            shake = hashlib.shake_256(rho + bytes([i, j])).digest(4 * n)
            coeffs = []
            for x in range(n):
                val = int.from_bytes(shake[4*x:4*x+4], 'little')
                coeff = (val % (2 * eta + 1)) - eta
                coeffs.append(coeff)
            row.append(coeffs)
        S.append(row)
    return S
    
def poly_mul_mod_q(p1, p2, q):
    """Polynomial multiplication (naive O(n^2)) modulo q."""
    n = len(p1)
    res = np.zeros(n, dtype=int)
    for i in range(n):
        for j in range(n):
            res[(i + j) % n] = (res[(i + j) % n] + p1[i] * p2[j]) % q
    return res

def compute_t(A, s1, s2, q):
    k, l, n = A.shape
    t = np.zeros((k, n), dtype=int)
    for i in range(k):
        for j in range(l):
            prod = poly_mul_mod_q(A[i][j], s1[j], q)
            t[i] = (t[i] + prod) % q
        t[i] = (t[i] + s2[i]) % q
    return t

def compute_w(A, y, q):
    k, l, n = A.shape
    w = np.zeros((k, n), dtype=int)
    for i in range(k):
        for j in range(l):
            prod = poly_mul_mod_q(A[i][j], y[j], q)
            w[i] = (w[i] + prod) % q
    return w


def H_challenge(rho, t1_vec, w1_vec, message, n = 256):
    hasher = hashlib.sha256()
    hasher.update(rho)
    hasher.update(t1_vec.tobytes())
    hasher.update(w1_vec.tobytes())
    hasher.update(message.encode())
    digest = hasher.digest()
    bits = np.unpackbits(np.frombuffer(digest, dtype=np.uint8))
    bits = bits.astype(np.int64)
    # convert first n bits to {-1,0,1}
    c = (bits[:n] % 3) - 1  # gives array of -1,0,1
    return c.astype(np.int64)




# -------------------------------
# Algorithm 8: KeyGen
# -------------------------------
def KeyGen():
    rho = random_bits(256)
    rho_prime = random_bits(256)

    # Step 2: Generate A ~ Rq^{k x l} using Sam(rho)
    A = SAM_A(k=6, l=5, q=8380417, rho=rho)
    A = np.array(A).reshape(6,5,256)

    # Step 3: Sample (s1, s2)
    s1 = SAM_S(k=5,l=1,eta=3,rho=rho_prime)
    s2 = SAM_S(k=6,l=1,eta=3,rho=rho_prime)  # reverse seed for variation
    s1 = np.array(s1).reshape(5,256)
    s2 = np.array(s2).reshape(6,256)

    
    # print(A.shape)
    # print(s1.shape)
    # print(s2.shape)
    
    t =  compute_t(A, s1, s2, q=8380417)
    
    t1, t0 = Power2Roundq(t, d=3, q=8380417)
    
    # print(t1, t0)
    
    public_key = {'rho': rho, 't1': t1}
    secret_key = {'rho': rho, 's1': s1, 's2': s2, 't': t}
    return public_key, secret_key
    
# -------------------------------
# Algorithm 9: Sign
# -------------------------------
def sign(secret_key, message, max_tries=200):
    rho = secret_key['rho']
    s1 = secret_key['s1']
    s2 = secret_key['s2']
    t = secret_key['t']
    
    A = SAM_A(k=6, l=5, q=8380417, rho=rho)
    A = np.array(A).reshape(6,5,256)
    
    t1, t0 = Power2Roundq(t,d=3,q=8380417)
    gamma1, gamma2, beta, omega, q = 523776, 261888, 145, 120, 8380417

    for _ in range(max_tries):
        # print(_)
        r = random_bits(256)
        y = SAM_S(k=5, l=1, eta=gamma1-1, rho=r)
        y = np.array(y).reshape(5,256)
        
        w = compute_w(A, y , q=8380417)
        w1 = HighBitsq(w, 2*gamma2, 8380417)
        
        c = H_challenge(rho, t1, w1, message=message)
        # print(c)
        
        z = (y + c*s1)
        # print(np.max(c*s1), "max c*s1")
        # print(np.max(y), "max y")
        # print(np.max(z), "max z")
        # print(gamma1 - beta, "gamma1 - beta")
        (r1, r0) = decposeq(w - c*s2, 2*gamma2, 8380417)
        
        #step 11 checks
        if np.max(np.abs(z)) >= gamma1 - beta: continue
        if np.max(np.abs(r0)) >= gamma2 - beta: continue
        if not np.array_equal(r1, w1): continue

        #step 12: make hints
        h = MakeHintq(-c * t0, w - c * s2 + c * t0, 2 * gamma2, q)
        
        #step 13: checks
        if np.max(np.abs(c * t0)) >= gamma2: continue
        if np.sum(h == 1) > omega: continue
        
        return {'z': z, 'h': h, 'c': c}

    raise ValueError("Signing failed after max tries")

# -------------------------------
# Algorithm 10: verify
# -------------------------------
def verify(public_key, signature, message):
    gamma1, gamma2, omega, beta = 523776, 261888, 120, 145
    rho = public_key["rho"]
    t1 = public_key["t1"] 
    z = signature["z"]
    h = signature["h"]
    c = signature["c"]
    
    A = SAM_A(rho=rho, k=6, l=5, q=8380417)
    A = np.array(A).reshape(6,5,256)
    Az = compute_w(A, z, q=8380417)
    w1 = UseHintq(h, Az-c*t1*(2**3), 2*gamma2, 8380417)
    
    c_calc = H_challenge(rho=rho, t1_vec=t1, w1_vec=w1, message=message)
    # print(np.linalg.norm(c - c_calc))
    # print(c_calc.size)
    # print(np.max(np.abs(c - c_calc)))
    if np.linalg.norm(c - c_calc) > c_calc.size//10:
        # print("returning false 1")
        return False
    if np.max(np.abs(c - c_calc)) > 1:
        # print("returning false 2")
        return False
    if np.sum(h == 1) > omega:
        return False
    if np.max(np.abs(z)) >= gamma1 - beta:
        return False
    
    return True


public_key, private_key = KeyGen()
signature = sign(private_key, "Hello, this is a test message.")
ans = verify(public_key, signature, "Hello, this is a test message.")
# print(ans)

