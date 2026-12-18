"""Demo TV2: ví dụ p=61, q=53; chỉ dùng học thuật."""
from pprint import pprint
from src.math_utils import mod_exp_trace, extended_gcd_trace, miller_rabin_trace
from src.rsa_core import validate_rsa_params

p,q,e,m = 61,53,17,65
n,phi=p*q,(p-1)*(q-1)
print("1. MILLER-RABIN")
for candidate in (p,q,561):
    result, steps=miller_rabin_trace(candidate)
    print(f"n={candidate}, probable_prime={result}")
    pprint(steps)
print("\n2. EUCLID MO RONG")
g,x,y,steps=extended_gcd_trace(e,phi)
d=x%phi
print(f"n={n}, phi={phi}, g={g}, x={x}, y={y}, d={d}")
pprint(steps)
print("\n3. MA HOA & GIAI MA")
c,steps=mod_exp_trace(m,e,n)
print(f"m={m}, e={e}, n={n}, c={c}")
pprint(steps)
plain,steps=mod_exp_trace(c,d,n)
print(f"c={c}, d={d}, n={n}, plain={plain}")
pprint(steps)
print("\n4. CANH BAO THAM SO")
pprint(validate_rsa_params(512,3))
pprint(validate_rsa_params(2048,65537))

