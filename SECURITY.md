# Security status

Only automated review has been performed; there has been no independent
cryptographic audit. Passing vectors does not
establish production suitability or side-channel resistance. Arithmetic uses
fixed-width limbs and fixed schedules for secret multiplication; the managed
runtime does not guarantee constant-time execution or reliable erasure.

Point parsing is intended for public data. Successful curve decoding does not
establish protocol suitability: callers must enforce identity, authentication,
key-distribution, and domain-separation requirements. P-256 has cofactor one.
Private signing or key-agreement scalars must be nonzero; general arithmetic
and random sampling include zero.

Protect and clear caller-owned secret buffers. Do not post secret keys or live
exploit material in public issues. Report suspected vulnerabilities privately
to the maintainer using GitHub private vulnerability reporting when available.
