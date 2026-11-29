# References / Related Articles

The three-layer design and the cryptanalysis follow these sources (also cited in the IEEE report).

## Books
1. W. Stallings, *Cryptography and Network Security: Principles and Practice*, 8th ed., Pearson, 2020.
2. B. A. Forouzan, *Cryptography and Network Security*, McGraw-Hill, 2008.

## Standards
3. NIST, *Data Encryption Standard (DES)*, FIPS PUB 46-3, 1999 — https://csrc.nist.gov/publications/detail/fips/46/3/final
4. NIST, *Advanced Encryption Standard (AES)*, FIPS PUB 197, 2001 — https://csrc.nist.gov/publications/detail/fips/197/final
5. *PKCS #1: RSA Cryptography Specifications v2.2*, RFC 8017, 2016 — https://www.rfc-editor.org/rfc/rfc8017
6. *HMAC: Keyed-Hashing for Message Authentication*, RFC 2104, 1997 — https://www.rfc-editor.org/rfc/rfc2104
7. *HMAC-based Key Derivation Function (HKDF)*, RFC 5869, 2010 — https://www.rfc-editor.org/rfc/rfc5869
8. *The Secure Real-time Transport Protocol (SRTP)*, RFC 3711, 2004 — https://www.rfc-editor.org/rfc/rfc3711

## Papers (the basis of the cascade / cryptanalysis models)
9. C. E. Shannon, "Communication theory of secrecy systems," *Bell Syst. Tech. J.*, 1949.
10. U. M. Maurer and J. L. Massey, "Cascade ciphers: The importance of being first," *J. Cryptology*, 1993 — the reason a cascade is at least as strong as its first cipher.
11. R. C. Merkle and M. E. Hellman, "On the security of multiple encryption," *CACM*, 1981 — why stacked key lengths do **not** simply add (meet-in-the-middle).
12. W. Diffie and M. E. Hellman, "New directions in cryptography," *IEEE Trans. Inf. Theory*, 1976.
13. R. Rivest, A. Shamir, L. Adleman, "A method for obtaining digital signatures and public-key cryptosystems," *CACM*, 1978.
14. M. Bellare and C. Namprempre, "Authenticated encryption: ... the generic composition paradigm," *ASIACRYPT*, 2000 — encrypt-then-MAC.
15. Electronic Frontier Foundation, *Cracking DES*, O'Reilly, 1998 — DES brute-force feasibility.

## Tools / libraries
- PyCryptodome (DES, AES, RSA, HKDF) — https://www.pycryptodome.readthedocs.io
- IEEE conference LaTeX template — https://www.overleaf.com/latex/templates/ieee-conference-template/grfzhhncsfqn
