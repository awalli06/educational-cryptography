"""4CR3 elliptic curve quiz toolkit (Python 3.8+, standard library only).
Small classroom curves, not production cryptography. Assumes prime p >= 5.
None represents infinity. a,b are curve coefficients; d,kE are secret scalars.
ECDSA defaults to lecture convention r = x_R; standard=True uses r = x_R % q.
"""
from math import isqrt, log2, gcd

INF = None

# 1. Finite-field arithmetic

def mod_inverse(x, p):
    """Return x^(-1) mod p; ValueError if no inverse exists."""
    return pow(x, -1, p)


def mod_divide(x, y, p):
    """x/y mod p is x * inverse(y) mod p, NOT floating-point division."""
    return (x * mod_inverse(y, p)) % p


def is_prime(n):
    """Trial division for small quiz parameters."""
    if n < 2:
        return False
    if n % 2 == 0:
        return n == 2
    return all(n % k for k in range(3, isqrt(n)+1, 2))

# 2. Curve definitions, listing points and group order

def valid_curve(a, b, p):
    """Check prime p >= 5 and nonzero discriminant (small p only)."""
    return p >= 5 and is_prime(p) and (4*a**3 + 27*b**2) % p != 0


def is_on_curve(P, a, b, p):
    """Does P satisfy y^2 = x^3 + ax + b (mod p)?"""
    if P is None:
        return True
    x, y = P
    return 0 <= x < p and 0 <= y < p and (y*y - x**3 - a*x - b) % p == 0


def find_points(a, b, p, verbose=True):
    """All points including infinity. O(p) enumeration for small p."""
    if not valid_curve(a, b, p):
        raise ValueError('Invalid curve or field')
    roots = {}
    for y in range(p):
        roots.setdefault(y*y % p, []).append(y)
    points = []
    for x in range(p):
        rhs = (x**3 + a*x + b) % p
        ys = roots.get(rhs, [])
        points.extend((x,y) for y in ys)
        if verbose:
            print(f'x={x}: RHS={rhs}, y={ys}')
    points.append(INF)
    if verbose:
        print('Points:', points, '(None = infinity)')
        print('Group order:', len(points))
    return points


def count_points(a, b, p):
    """Count the finite points AND the point at infinity."""
    return len(find_points(a, b, p, verbose=False))

# 3. Point arithmetic. Inputs must be valid points on the SAME curve.
# b is unnecessary in the addition formulas, so only a,p are passed.

def point_negate(P, p):
    """-P = (x,-y mod p)."""
    return None if P is None else (P[0], -P[1] % p)


def point_add(P, Q, a, p, verbose=True):
    """P+Q, including identity, inverse and doubling special cases."""
    if P is None or Q is None:
        R = Q if P is None else P
        if verbose:
            print(f'{P} + {Q} = {R} (identity)')
        return R
    x1, y1 = P
    x2, y2 = Q
    # Vertical line, including doubling when y=0: no inverse needed.
    if x1 == x2 and (y1+y2) % p == 0:
        if verbose:
            print(f'{P} + {Q} = infinity')
        return None
    if P == Q:
        numerator, denominator = 3*x1*x1+a, 2*y1
        operation = 'doubling'
    else:
        numerator, denominator = y2-y1, x2-x1
        operation = 'addition'
    inv = mod_inverse(denominator, p)
    m = (numerator * inv) % p
    x3 = (m*m-x1-x2) % p
    y3 = (m*(x1-x3)-y1) % p
    R = (x3,y3)
    if verbose:
        print(f'{operation}: {P} + {Q}')
        print(f'm = {numerator % p} * {denominator % p}^(-1) mod {p}')
        print(f'denominator inverse = {inv}; m = {m}')
        print(f'x3 = {x3}; y3 = {y3}; result = {R}')
    return R


def point_double(P, a, p, verbose=True):
    """[2]P = P+P."""
    return point_add(P, P, a, p, verbose)


def scalar_multiply(d, P, a, p, verbose=True):
    """[d]P via right-to-left double-and-add, O(log d) point operations."""
    if d < 0:
        return scalar_multiply(-d, point_negate(P,p), a,p,verbose)
    R, Q = None, P
    if verbose:
        print(f'[{d}]{P}, binary = {d:b}')
    i = 0
    while d > 0:
        bit = d % 2
        oldQ = Q
        if bit:
            R = point_add(R,Q,a,p,False)
        Q = point_double(Q,a,p,False)
        if verbose:
            print(f'bit {i}={bit}: Q={oldQ}, R={R}, next Q={Q}')
        d //= 2
        i += 1
    if verbose:
        print('Result:', R)
    return R

# 4. Hasse bounds, point orders and generators

def hasse_bounds(p):
    """Integer bounds p+1 +/- floor(2*sqrt(p))."""
    h = isqrt(4*p)
    return p+1-h, p+1+h


def point_order(P, a, p, verbose=True):
    """Smallest positive n with [n]P = infinity. Small curves only."""
    R = None
    for n in range(1, hasse_bounds(p)[1]+1):
        R = point_add(R,P,a,p,False)
        if R is None:
            if verbose:
                print(f'ord({P}) = {n}')
            return n
    raise ValueError('Order not found: check point and curve')


def point_multiples(P, a, p, verbose=True):
    """Dictionary n -> [n]P, from 0 up to and including ord(P)."""
    n = point_order(P,a,p,False)
    R = None
    result = {0:None}
    for k in range(1,n+1):
        R = point_add(R,P,a,p,False)
        result[k] = R
        if verbose:
            print(f'[{k}]P = {R}')
    return result


def find_generators(a,b,p,verbose=True):
    """All points of order |E|; empty if the group is not cyclic."""
    points = find_points(a,b,p,False)
    generators = [P for P in points if point_order(P,a,p,False)==len(points)]
    if verbose:
        print('Group order:',len(points),'Generators:',generators)
    return generators


def subgroup_generator(a,b,p,q,verbose=True):
    """Find a nonidentity point of prime order q by enumerating points."""
    if not is_prime(q):
        raise ValueError('q must be prime')
    for P in find_points(a,b,p,False):
        if P is not None and scalar_multiply(q,P,a,p,False) is None:
            if verbose:
                print(f'Generator of order {q}: {P}')
            return P
    return None


def multiple_order(n,k):
    """If ord(P)=n, ord([k]P)=n/gcd(n,k)."""
    return n//gcd(n,k)

# 5. ECDLP and security

def ecdlp(P,T,a,p,verbose=True):
    """Find 0 <= d < ord(P) with [d]P=T, by brute force. Small curves only."""
    n = point_order(P,a,p,False)
    R = None
    for d in range(n):
        if R == T:
            if verbose:
                print(f'[{d}]{P} = {T}')
            return d
        R = point_add(R,P,a,p,False)
    if verbose:
        print('T is not in the subgroup generated by P')
    return None


def security_bits(q):
    """Approximate generic security = log2(sqrt(q)) for subgroup order q."""
    return log2(q)/2


def security_from_parameter_bits(bits):
    """Lecture estimate for a group of roughly 2**bits elements."""
    return bits/2

# 6. Elliptic curve Diffie-Hellman

def ecdh_public_key(P, private, a, p, verbose=True):
    """Public key = [private]P."""
    if private <= 0:
        raise ValueError('Private scalar must be positive')
    return scalar_multiply(private,P,a,p,verbose)


def ecdh_shared_secret(other_public, private, a,p,verbose=True):
    """Shared point = [own private]other public. Assumes valid public point."""
    if other_public is None or private <= 0:
        raise ValueError('Invalid classroom key')
    return scalar_multiply(private,other_public,a,p,verbose)


def ecdh(P, private_A, private_B,a,p,verbose=True):
    """Return shared point, and print both public keys and shared points."""
    kA = ecdh_public_key(P,private_A,a,p,False)
    kB = ecdh_public_key(P,private_B,a,p,False)
    SA = ecdh_shared_secret(kB,private_A,a,p,False)
    SB = ecdh_shared_secret(kA,private_B,a,p,False)
    if verbose:
        print('Alice public key:',kA,'Bob public key:',kB)
        print('Alice shared:',SA,'Bob shared:',SB,'Match:',SA==SB)
    assert SA==SB
    return SA

# 7. ECDSA. Assume valid base point of prime order q and valid public key.
# hx is h(x) already supplied as an integer in quiz questions.

def ecdsa_keys(A,d,a,p,verbose=True):
    """Public key B=[d]A."""
    if d <= 0:
        raise ValueError('Private scalar must be positive')
    B=scalar_multiply(d,A,a,p,False)
    if verbose:
        print('Public key B =',B)
    return B


def ecdsa_sign(hx,A,d,kE,a,p,q,verbose=True,standard=False):
    """Return (r,s). Default lecture r=x_R; standard=True reduces r mod q."""
    if not (0<d<q and 0<kE<q):
        raise ValueError('d and kE must lie in 1,...,q-1')
    R=scalar_multiply(kE,A,a,p,False)
    if R is None:
        raise ValueError('R is infinity: choose another kE')
    r=R[0] % q if standard else R[0]
    k_inv=mod_inverse(kE,q)
    s=((hx+d*r)*k_inv)%q
    if s==0 or r%q==0:
        raise ValueError('Zero signature component modulo q: choose another kE')
    if verbose:
        print(f'R = {R}; r = {r}; kE_inverse = {k_inv}')
        print(f's = ({hx} + {d}*{r})*{k_inv} mod {q} = {s}')
    return r,s


def ecdsa_verify(hx,r,s,A,B,a,p,q,verbose=True,standard=False):
    """Reconstruct P=[u1]A+[u2]B, compare its x-coordinate with r."""
    if not (0<r<(q if standard else p) and 0<s<q) or r%q==0 or B is None:
        if verbose:
            print('Invalid signature range or public key')
        return False
    w=mod_inverse(s,q)
    u1=w*hx%q
    u2=w*r%q
    P1=scalar_multiply(u1,A,a,p,False)
    P2=scalar_multiply(u2,B,a,p,False)
    P=point_add(P1,P2,a,p,False)
    t=None if P is None else (P[0]%q if standard else P[0])
    valid=t==r
    if verbose:
        print(f'w={w}; u1={u1}; u2={u2}')
        print(f'[u1]A={P1}; [u2]B={P2}; P={P}')
        print(f'Comparison: {t} == {r}; valid = {valid}')
    return valid


def ecdsa_nonce_reuse(h1,s1,h2,s2,r,q,verbose=True):
    """Classroom example: same actual nonce, same r, distinct hashes mod q.
    Same r alone is not proof of same nonce (opposite points can share x).
    Returns (kE,d); verify candidates against known public key when available.
    """
    kE=(h1-h2)*mod_inverse(s1-s2,q)%q
    d=(s1*kE-h1)*mod_inverse(r,q)%q
    if verbose:
        print('Recovered kE:',kE,'d:',d)
    return kE,d

# 8. Worked examples and self-tests

def self_test():
    assert valid_curve(1,1,13) and not valid_curve(0,0,13)
    assert find_points(1,1,7,False)==[(0,1),(0,6),(2,2),(2,5),None]
    assert count_points(1,1,13)==18
    P=(5,1)
    assert point_add(P,(11,2),1,13,False)==(1,4)
    assert point_double(P,1,13,False)==(4,11)
    assert point_add(P,point_negate(P,13),1,13,False) is None
    assert point_double((7,0),1,13,False) is None
    assert scalar_multiply(0,P,1,13,False) is None
    assert scalar_multiply(-1,P,1,13,False)==(5,12)
    assert scalar_multiply(13,P,1,13,False)==(12,5)
    assert point_order(P,1,13,False)==18
    assert P in find_generators(1,1,13,False)
    assert point_order(subgroup_generator(1,1,13,3,False),1,13,False)==3
    assert hasse_bounds(13)==(7,21)
    assert ecdlp(P,(12,8),1,13,False)==5
    assert ecdlp((7,0),P,1,13,False) is None
    assert ecdh(P,5,12,1,13,False)==(10,7)
    assert ecdh(P,4,7,1,13,False)==(11,2)
    A=(2,7); B=ecdsa_keys(A,8,2,29,False)
    assert B==(12,7)
    assert scalar_multiply(17,A,2,29,False)==(27,5)
    for standard in (False,True):
        r,s=ecdsa_sign(21,A,8,17,2,29,29,False,standard)
        assert (r,s)==(27,2)
        assert ecdsa_verify(21,r,s,A,B,2,29,29,False,standard)
        assert not ecdsa_verify(21,r,0,A,B,2,29,29,False,standard)
    # Test nonce-reuse arithmetic on two signatures with same actual nonce.
    r2,s2=ecdsa_sign(22,A,8,17,2,29,29,False)
    assert r2==r and ecdsa_nonce_reuse(21,s,22,s2,r,29,False)==(17,8)
    # Distinct p and q: find valid signatures for both conventions.
    A3=subgroup_generator(1,1,13,3,False)
    assert A3 is not None
    for standard in (False,True):
        B3=ecdsa_keys(A3,1,1,13,False)
        # Curve above has order-3 points x=10, so standard r=1, lecture r=10.
        r3,s3=ecdsa_sign(0,A3,1,1,1,13,3,False,standard)
        assert ecdsa_verify(0,r3,s3,A3,B3,1,13,3,False,standard)
    print('All self-tests passed.')


if __name__=='__main__':
    p = 17**38
    q = 38**25
    a = p*q
    # a mod 47
    a = a % 47
    print (a)
    b = 5**21
    b = b % 47
    print(b)
